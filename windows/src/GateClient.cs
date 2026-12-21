using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

internal static class GateClient
{
    private static string ResolveInstallBase()
    {
        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        DirectoryInfo parent = Directory.GetParent(exeDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (parent != null && File.Exists(Path.Combine(parent.FullName, "install-meta.json")))
            return parent.FullName;
        return @"C:\ProgramData\ClaudeWindowsGuard";
    }

    private static int ResolveGatePort()
    {
        // Security: never trust CLAUDE_GUARD_GATE_PORT from caller env (would let a process
        // redirect managed-settings UserPromptSubmit hook to a fake local TCP listener).
        string metaPath = Path.Combine(ResolveInstallBase(), "install-meta.json");
        if (File.Exists(metaPath))
        {
            try
            {
                string meta = File.ReadAllText(metaPath, Encoding.UTF8);
                int port = ReadJsonInt(meta, "gate_port", 0);
                if (port > 0 && port <= 65535)
                    return port;
            }
            catch { }
        }
        return 18411;
    }

    private static string UnescapeJson(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        StringBuilder sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '\\' && i + 1 < s.Length)
            {
                char n = s[++i];
                switch (n)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (i + 4 < s.Length)
                        {
                            string hex = s.Substring(i + 1, 4);
                            int code;
                            if (int.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out code))
                            {
                                sb.Append((char)code);
                                i += 4;
                                break;
                            }
                        }
                        sb.Append("\\u");
                        break;
                    default:
                        sb.Append(n);
                        break;
                }
            }
            else
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    private static string ReadJsonString(string json, string key)
    {
        Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        if (!m.Success) return "";
        return UnescapeJson(m.Groups[1].Value);
    }

    private static int ReadJsonInt(string json, string key, int fallback)
    {
        Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(-?\\d+)");
        int v;
        if (m.Success && int.TryParse(m.Groups[1].Value, out v)) return v;
        return fallback;
    }

    public static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        string mode = args.Length > 0 ? args[0].Trim().ToLowerInvariant() : "status";
        string wireCmd;
        if (mode == "submit") wireCmd = "client-submit\n";
        else if (mode == "report" || mode == "check") wireCmd = "client-report\n";
        else wireCmd = "client-status\n";

        int port = ResolveGatePort();
        try
        {
            using (TcpClient client = new TcpClient())
            {
                IAsyncResult ar = client.BeginConnect("127.0.0.1", port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(1500))
                    throw new SocketException((int)SocketError.TimedOut);
                client.EndConnect(ar);
                client.ReceiveTimeout = 40000;
                client.SendTimeout = 5000;

                using (NetworkStream ns = client.GetStream())
                {
                    byte[] req = Encoding.ASCII.GetBytes(wireCmd);
                    ns.Write(req, 0, req.Length);
                    ns.Flush();

                    using (StreamReader sr = new StreamReader(ns, Encoding.UTF8))
                    {
                        string line = sr.ReadLine();
                        if (string.IsNullOrWhiteSpace(line))
                            throw new IOException("empty response from guard daemon");

                        string stdoutText = ReadJsonString(line, "stdout");
                        string stderrText = ReadJsonString(line, "stderr");
                        int exitCode = ReadJsonInt(line, "exit_code", 2);

                        if (!string.IsNullOrEmpty(stdoutText))
                            Console.WriteLine(stdoutText);
                        if (!string.IsNullOrEmpty(stderrText))
                            Console.Error.WriteLine(stderrText);
                        return exitCode;
                    }
                }
            }
        }
        catch
        {
            if (mode == "status")
            {
                Console.WriteLine("\x1b[31m不符合 0/13 | 守卫检测服务不可用\x1b[0m");
                return 0;
            }
            string msg = "不符合 0/13  守卫检测服务不可用（请通过 claude 守卫入口启动或运行 claude-guard daemon start）";
            if (mode == "report" || mode == "check")
                Console.WriteLine(msg);
            else
                Console.Error.WriteLine(msg);
            return 2;
        }
    }
}
