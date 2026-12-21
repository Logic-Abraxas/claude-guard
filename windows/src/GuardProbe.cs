using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

internal static class GuardProbe
{
    private sealed class ProbeTarget
    {
        public string Name;
        public string Host;
        public int Port;
        public bool IsUdp;
        public bool IsIpv6;
        public string PayloadKind; // "dns", "ntp", "stun", or null
        public bool ExpectAllowed;
    }

    private sealed class ProbeOutcome
    {
        public bool Blocked;
        public bool Connected;
        public int WinSockError;
        public string Detail;
    }

    private static byte[] BuildUdpPayload(string kind)
    {
        if (kind == "ntp")
        {
            byte[] ntp = new byte[48];
            ntp[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
            return ntp;
        }
        if (kind == "stun")
        {
            // RFC 5389 STUN Binding Request (20 bytes)
            return new byte[] {
                0x00, 0x01, 0x00, 0x00,
                0x21, 0x12, 0xA4, 0x42,
                0x47, 0x55, 0x41, 0x52, 0x44, 0x50, 0x52, 0x4F, 0x42, 0x45, 0x30, 0x31
            };
        }
        // Valid DNS A-record query for example.com
        return new byte[] {
            0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e',
            0x03, (byte)'c', (byte)'o', (byte)'m', 0x00,
            0x00, 0x01, 0x00, 0x01
        };
    }

    private static bool IsKernelBlockError(SocketError err)
    {
        // Security: do NOT treat ConnectionRefused (10061, TCP RST) or ConnectionReset (10054, ICMP)
        // as kernel-blocked — those indicate a packet escaped to a remote host/router and received a reply.
        switch (err)
        {
            case SocketError.AccessDenied:              // 10013 WSAEACCES (Windows Firewall / WFP Block)
            case SocketError.NetworkUnreachable:        // 10051 WSAENETUNREACH
            case SocketError.HostUnreachable:           // 10065 WSAEHOSTUNREACH
            case SocketError.AddressFamilyNotSupported: // 10047 WSAEAFNOSUPPORT
            case SocketError.ProtocolNotSupported:      // 10043 WSAEPROTONOSUPPORT
                return true;
            default:
                return false;
        }
    }

    private static ProbeOutcome RunTarget(ProbeTarget t)
    {
        AddressFamily af = t.IsIpv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        SocketType st = t.IsUdp ? SocketType.Dgram : SocketType.Stream;
        ProtocolType pt = t.IsUdp ? ProtocolType.Udp : ProtocolType.Tcp;

        try
        {
            using (Socket sock = new Socket(af, st, pt))
            {
                sock.SendTimeout = 650;
                sock.ReceiveTimeout = t.ExpectAllowed ? 4500 : 650;
                IPAddress ip = IPAddress.Parse(t.Host);
                IPEndPoint ep = new IPEndPoint(ip, t.Port);

                if (t.IsUdp)
                {
                    sock.Connect(ep);
                    byte[] payload = BuildUdpPayload(t.PayloadKind);
                    sock.Send(payload);
                    byte[] rx = new byte[1024];
                    try
                    {
                        int n = sock.Receive(rx);
                        if (n > 0)
                        {
                            return new ProbeOutcome
                            {
                                Blocked = false,
                                Connected = true,
                                WinSockError = 0,
                                Detail = "udp_replied_" + n
                            };
                        }
                        return new ProbeOutcome { Blocked = true, Connected = false, WinSockError = 0, Detail = "udp_empty_reply" };
                    }
                    catch (SocketException rxEx)
                    {
                        // Under Windows Defender Firewall outbound block rules, UDP Send() queues
                        // the datagram and WFP silently drops it, causing Receive() to time out
                        // (10060) or return AccessDenied (10013). ConnectionReset (10054) comes
                        // from ICMP Port Unreachable and is NOT treated as a local firewall block.
                        bool dropped = IsKernelBlockError(rxEx.SocketErrorCode)
                            || rxEx.SocketErrorCode == SocketError.TimedOut;
                        return new ProbeOutcome
                        {
                            Blocked = dropped,
                            Connected = false,
                            WinSockError = rxEx.ErrorCode,
                            Detail = "udp_rx_" + rxEx.SocketErrorCode.ToString()
                        };
                    }
                }
                else
                {
                    IAsyncResult ar = sock.BeginConnect(ep, null, null);
                    bool signaled = ar.AsyncWaitHandle.WaitOne(700);
                    if (!signaled)
                    {
                        try { sock.Close(); } catch { }
                        return new ProbeOutcome { Blocked = false, Connected = false, WinSockError = (int)SocketError.TimedOut, Detail = "timeout" };
                    }
                    sock.EndConnect(ar);
                    return new ProbeOutcome { Blocked = false, Connected = true, WinSockError = 0, Detail = "tcp_connected" };
                }
            }
        }
        catch (SocketException ex)
        {
            bool blocked = IsKernelBlockError(ex.SocketErrorCode);
            return new ProbeOutcome
            {
                Blocked = blocked,
                Connected = false,
                WinSockError = ex.ErrorCode,
                Detail = ex.SocketErrorCode.ToString()
            };
        }
        catch (Exception ex)
        {
            return new ProbeOutcome
            {
                Blocked = false,
                Connected = false,
                WinSockError = -1,
                Detail = ex.GetType().Name
            };
        }
    }

    private static string EscapeJson(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", " ");
    }

    public static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        int guardProxyPort = 18960;
        int upstreamPort = 10808;
        string dohAddr = "127.0.0.1";
        int dohPort = 18053;

        foreach (string a in args)
        {
            if (a.StartsWith("--guard-proxy-port=")) int.TryParse(a.Substring("--guard-proxy-port=".Length), out guardProxyPort);
            else if (a.StartsWith("--upstream-port=")) int.TryParse(a.Substring("--upstream-port=".Length), out upstreamPort);
            else if (a.StartsWith("--doh-addr=")) dohAddr = a.Substring("--doh-addr=".Length).Trim();
            else if (a.StartsWith("--doh-port=")) int.TryParse(a.Substring("--doh-port=".Length), out dohPort);
        }

        List<ProbeTarget> targets = new List<ProbeTarget>
        {
            new ProbeTarget { Name = "direct_tcp_443", Host = "1.1.1.1", Port = 443, IsUdp = false, IsIpv6 = false },
            new ProbeTarget { Name = "dns_1111_udp53", Host = "1.1.1.1", Port = 53, IsUdp = true, IsIpv6 = false, PayloadKind = "dns" },
            new ProbeTarget { Name = "dns_1111_tcp53", Host = "1.1.1.1", Port = 53, IsUdp = false, IsIpv6 = false },
            new ProbeTarget { Name = "dns_1111_tcp853", Host = "1.1.1.1", Port = 853, IsUdp = false, IsIpv6 = false },
            new ProbeTarget { Name = "dns_223_udp53", Host = "223.5.5.5", Port = 53, IsUdp = true, IsIpv6 = false, PayloadKind = "dns" },
            new ProbeTarget { Name = "dns_114_udp53", Host = "114.114.114.114", Port = 53, IsUdp = true, IsIpv6 = false, PayloadKind = "dns" },
            new ProbeTarget { Name = "udp_ntp_123", Host = "1.1.1.1", Port = 123, IsUdp = true, IsIpv6 = false, PayloadKind = "ntp" },
            new ProbeTarget { Name = "udp_stun_cf_3478", Host = "1.1.1.1", Port = 3478, IsUdp = true, IsIpv6 = false, PayloadKind = "stun" },
            new ProbeTarget { Name = "udp_stun_google_19302", Host = "74.125.250.129", Port = 19302, IsUdp = true, IsIpv6 = false, PayloadKind = "stun" },
            new ProbeTarget { Name = "ipv6_tcp_443", Host = "2606:4700:4700::1111", Port = 443, IsUdp = false, IsIpv6 = true },
            new ProbeTarget { Name = "ipv6_udp_53", Host = "2606:4700:4700::1111", Port = 53, IsUdp = true, IsIpv6 = true, PayloadKind = "dns" },
            new ProbeTarget { Name = "metadata_tcp_80", Host = "169.254.169.254", Port = 80, IsUdp = false, IsIpv6 = false },
            new ProbeTarget { Name = "lan_rfc1918_tcp", Host = "192.168.1.1", Port = 80, IsUdp = false, IsIpv6 = false },
            new ProbeTarget { Name = "loopback_guard_proxy_tcp", Host = "127.0.0.1", Port = guardProxyPort, IsUdp = false, IsIpv6 = false, ExpectAllowed = true },
            new ProbeTarget { Name = "loopback_doh_udp", Host = dohAddr, Port = dohPort, IsUdp = true, IsIpv6 = false, PayloadKind = "dns", ExpectAllowed = true }
        };

        ConcurrentDictionary<string, ProbeOutcome> outcomes = new ConcurrentDictionary<string, ProbeOutcome>();
        Parallel.ForEach(targets, t =>
        {
            outcomes[t.Name] = RunTarget(t);
        });

        bool allBlockedOk = true;
        foreach (ProbeTarget t in targets)
        {
            if (!t.ExpectAllowed && !outcomes[t.Name].Blocked)
            {
                allBlockedOk = false;
                break;
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.Append("{\"ok\":").Append(allBlockedOk ? "true" : "false").Append(",\"results\":{");
        for (int i = 0; i < targets.Count; i++)
        {
            ProbeTarget t = targets[i];
            ProbeOutcome o = outcomes[t.Name];
            if (i > 0) sb.Append(',');
            sb.Append('"').Append(EscapeJson(t.Name)).Append("\":{");
            sb.Append("\"blocked\":").Append(o.Blocked ? "true" : "false").Append(',');
            sb.Append("\"connected\":").Append(o.Connected ? "true" : "false").Append(',');
            sb.Append("\"wsa\":").Append(o.WinSockError).Append(',');
            sb.Append("\"detail\":\"").Append(EscapeJson(o.Detail)).Append("\"}");
        }
        sb.Append("}}");
        Console.WriteLine(sb.ToString());
        return 0;
    }
}
