using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

internal static class ClaudeShim
{
    private static string ResolveInstallBase()
    {
        // Security: never trust CLAUDE_GUARD_HOME from untrusted caller environment;
        // derive the admin-protected install directory strictly from this shim's own path.
        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        DirectoryInfo parent = Directory.GetParent(exeDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (parent != null && Directory.Exists(Path.Combine(parent.FullName, "guard")))
            return parent.FullName;
        return @"C:\ProgramData\ClaudeWindowsGuard";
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
        if (!m.Success) return null;
        return UnescapeJson(m.Groups[1].Value);
    }

    private static string ResolvePython(string installBase)
    {
        string metaPath = Path.Combine(installBase, "install-meta.json");
        if (File.Exists(metaPath))
        {
            try
            {
                string meta = File.ReadAllText(metaPath, Encoding.UTF8);
                string py = ReadJsonString(meta, "python_exe");
                if (!string.IsNullOrWhiteSpace(py) && File.Exists(py))
                    return py;
            }
            catch { }
        }
        return "python.exe";
    }

    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        if (arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0) return arg;
        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0) sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    public static int Main(string[] args)
    {
        string installBase = ResolveInstallBase();
        string pythonExe = ResolvePython(installBase);
        string exeName = Path.GetFileNameWithoutExtension(Process.GetCurrentProcess().MainModule.FileName).ToLowerInvariant();
        bool isGuardCli = exeName == "claude-guard";

        string launcherScript = Path.Combine(installBase, "run_launcher.py");
        StringBuilder argLine = new StringBuilder();
        argLine.Append("-I ").Append(QuoteArg(launcherScript));
        if (isGuardCli)
        {
            argLine.Append(" --guard-cli");
        }
        foreach (string a in args)
        {
            argLine.Append(' ').Append(QuoteArg(a));
        }

        ProcessStartInfo psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            Arguments = argLine.ToString(),
            UseShellExecute = false,
            WorkingDirectory = Environment.CurrentDirectory
        };
        psi.EnvironmentVariables["PYTHONUTF8"] = "1";
        psi.EnvironmentVariables.Remove("CLAUDE_GUARD_HOME");

        try
        {
            Console.CancelKeyPress += (sender, e) => { e.Cancel = true; };
            using (Process p = Process.Start(psi))
            {
                if (p == null)
                {
                    Console.Error.WriteLine("Claude Windows Guard: failed to launch Python runtime.");
                    return 2;
                }
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Claude Windows Guard launch error: " + ex.Message);
            return 2;
        }
    }
}
