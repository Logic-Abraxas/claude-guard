import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
import browser
from routing import destination,tunnel,proxy_label,prefetch_dns,v2rayn_state

def geo(api):
    import threading
    threading.Thread(target=lambda: v2rayn_state(refresh=True), daemon=True).start()
    try:
        ref_source=proxy_label()+" 参考出口"
    except Exception:
        ref_source="代理参考出口"
    api_host = urlsplit(api).hostname or "api.anthropic.com"
    domains=[(api_host,"API 域名"),("www.cloudflare.com",ref_source)]
    prefetched = False
    for host,source in domains:
        try:
            ip_dst = destination(host.encode())
            if not prefetched:
                prefetched = True
                threading.Thread(target=prefetch_dns, args=(("ipinfo.io", "ipwho.is", "www.cloudflare.com"),), daemon=True).start()
            trace=tunnel(ip_dst,host,"/cdn-cgi/trace").decode()
            fields=dict(s.split("=",1) for s in trace.splitlines() if "=" in s)
            ip=ipaddress.IPv4Address(fields["ip"])
            if not ip.is_global:
                continue
            return locate(ip,fields["loc"]),f"{source} {ip} ({fields['loc']}，语言按地区推定)"
        except Exception:
            continue
    return None,"出口未知"

_geo_cache={}
_ip_geo_cache={}
_IP_GEO_TTL_SEC = 21600
_IP_GEO_STALE_MAX_SEC = 86400

def _parse_ipinfo(key, loc):
    cc = str(loc.get("country") or "").strip().upper()
    if loc.get("ip") != key or not re.fullmatch("[A-Z]{2}", cc):
        raise ValueError("unverified ipinfo geography")
    tz = str(loc.get("timezone") or "").strip()
    ZoneInfo(tz)
    return {
        "ip": key,
        "cc": cc,
        "country": cc,
        "region": str(loc.get("region") or ""),
        "city": str(loc.get("city") or ""),
        "tz": tz,
        "isp": str(loc.get("org") or ""),
    }

def _parse_ipwho(key, loc):
    cc = str(loc.get("country_code") or "").strip().upper()
    if not loc.get("success") or loc.get("ip") != key or not re.fullmatch("[A-Z]{2}", cc):
        raise ValueError("unverified ipwho geography")
    tz = str((loc.get("timezone") or {}).get("id") or "").strip()
    ZoneInfo(tz)
    return {
        "ip": key,
        "cc": cc,
        "country": str(loc.get("country") or ""),
        "region": str(loc.get("region") or ""),
        "city": str(loc.get("city") or ""),
        "tz": tz,
        "isp": str((loc.get("connection") or {}).get("isp") or ""),
    }

def ip_geo(ip):
    import time
    addr=ipaddress.IPv4Address(str(ip))
    if not addr.is_global:
        raise ValueError("non-global IP")
    key=str(addr)
    now=time.monotonic()
    old=_ip_geo_cache.get(key)
    if old and now-old[0]<_IP_GEO_TTL_SEC:
        return old[1]
    last_err=None
    providers=(
        ("ipinfo.io", f"/{key}/json", _parse_ipinfo),
        ("ipwho.is", f"/{key}", _parse_ipwho),
    )
    for service, path, parser in providers:
        try:
            loc=json.loads(tunnel(destination(service.encode()),service,path,timeout=8))
            info=parser(key, loc)
            if len(_ip_geo_cache)>128: _ip_geo_cache.clear()
            _ip_geo_cache[key]=(time.monotonic(),info)
            return info
        except Exception as exc:
            last_err=exc
            continue
    if old and now-old[0]<_IP_GEO_STALE_MAX_SEC:
        return old[1]
    raise last_err or ValueError("unverified geography")

_COMMON_LANG = {
    "US": "en", "GB": "en", "CA": "en", "AU": "en", "NZ": "en", "SG": "en",
    "IE": "en", "JP": "ja", "KR": "ko", "DE": "de", "FR": "fr", "NL": "nl",
    "ES": "es", "IT": "it", "SE": "sv", "CH": "de", "CN": "zh", "TW": "zh", "HK": "zh",
}

def locate(ip,cc):
    import time
    key=(str(ip),cc)
    old=_geo_cache.get(key)
    if old and time.monotonic()-old[0]<_IP_GEO_TTL_SEC:
        return old[1]
    info=ip_geo(ip)
    if cc!=info["cc"] or not re.fullmatch("[A-Z]{2}",cc):
        raise ValueError("unverified geography")
    zone=info["tz"]
    lang=_COMMON_LANG.get(cc)
    if not lang:
        lang=subprocess.check_output(["/usr/bin/node","-e","console.log(new Intl.Locale('und-'+process.argv[1]).maximize().language)",cc],stdin=subprocess.DEVNULL,text=True).strip()
    pair=valid((zone,lang+"-"+cc))
    if len(_geo_cache)>128: _geo_cache.clear()
    _geo_cache[key]=(time.monotonic(),pair)
    return pair

def system_default():
    file=Path("/etc/localtime").resolve()
    try:
        zone=str(file.relative_to("/usr/share/zoneinfo"))
        ZoneInfo(zone)
    except (ValueError,KeyError):
        zone="Etc/UTC"
    raw=Path("/etc/default/locale").read_text() if Path("/etc/default/locale").is_file() else ""
    match=re.search(r"^LANG=([a-zA-Z_]+)",raw.replace(chr(34),"").replace(chr(39),""),re.M)
    lang=match[1].replace("_","-") if match else "C"
    return zone,lang

def valid(pair):
    zone,lang=pair
    ZoneInfo(zone)
    if not re.fullmatch(r"(?:[a-z]{2,3}-[A-Z]{2}|C|POSIX)",lang):
        raise ValueError("invalid language")
    return zone,lang

def same(a,b):
    return a and b and Path("/usr/share/zoneinfo",a[0]).resolve()==Path("/usr/share/zoneinfo",b[0]).resolve() and a[1].lower()==b[1].lower()

def locale_dir(root,lang):
    name=lang.replace("-","_")
    if name in ("C","POSIX"):
        return None
    supported=subprocess.check_output(["locale","-a"],text=True).lower().splitlines()
    if name.lower()+".utf8" in supported:
        return None
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    target=root/(name+".UTF-8")
    if not target.is_dir():
        with tempfile.TemporaryDirectory(dir=root) as d:
            tmp=Path(d)/target.name
            subprocess.run(["/usr/bin/localedef","--no-archive","-i",name,"-f","UTF-8",str(tmp)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            try: tmp.rename(target)
            except OSError:
                if not target.is_dir(): raise
    return root

def _save_pref(root, cfg, key, value):
    import fcntl
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = json.loads(cfg.read_text()) if cfg.is_file() else {}
        current[key] = list(value)
        with tempfile.NamedTemporaryFile(mode="w", dir=root, delete=False) as out:
            json.dump(current, out)
        os.replace(out.name, cfg)

def sync_system_region(target, interactive=False):
    helper = "/usr/local/lib/claude-dns-guard/project/distro-region"
    payload = json.dumps(list(target))
    try:
        subprocess.run(["/usr/bin/sudo", "-n", helper], input=payload, text=True, timeout=70, check=True)
        return True, system_default()
    except (OSError, subprocess.SubprocessError):
        pass
    if interactive and os.path.exists("/dev/tty"):
        try:
            # Prompt sudo password on /dev/tty only if passwordless sudoers rule is absent
            subprocess.run(["/usr/bin/sudo", helper], input=payload, text=True, timeout=90, check=True)
            return True, system_default()
        except (OSError, subprocess.SubprocessError):
            pass
    return False, system_default()

def _confirm_sync_prompt(message):
    """Show a default-YES confirmation dialog (whiptail or TTY Enter prompt). Pressing Enter / clicking OK confirms."""
    if os.path.exists("/usr/bin/whiptail") and os.path.exists("/dev/tty"):
        try:
            with open("/dev/tty", "rb", buffering=0) as inp, open("/dev/tty", "wb", buffering=0) as out:
                res = subprocess.run(
                    [
                        "/usr/bin/whiptail",
                        "--title", "Claude Guard 区域一键对齐",
                        "--yes-button", "确定 (一键同步)",
                        "--no-button", "暂不修改",
                        "--yesno", message,
                        "17", "76",
                    ],
                    stdin=inp,
                    stdout=out,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            return res.returncode == 0
        except OSError:
            pass
    print("\n" + "=" * 64, file=sys.stderr)
    print(message, file=sys.stderr)
    print("=" * 64, file=sys.stderr)
    try:
        if os.path.exists("/dev/tty"):
            with open("/dev/tty", "r", encoding="utf-8", errors="ignore") as tty_in, open("/dev/tty", "w", encoding="utf-8") as tty_out:
                tty_out.write("按 Enter 或输入 Y 自动一键同步以上全部设置 [Y/n]: ")
                tty_out.flush()
                ans = tty_in.readline().strip().lower()
        else:
            sys.stderr.write("按 Enter 或输入 Y 自动一键同步以上全部设置 [Y/n]: ")
            sys.stderr.flush()
            ans = sys.stdin.readline().strip().lower()
    except OSError:
        return False
    return ans in ("", "y", "yes")

def _apply_full_region_sync(root, cfg, target, system, browser_cfg, interactive=False):
    if not same(system, target):
        ok_sys, system = sync_system_region(target, interactive=interactive)
        if not ok_sys:
            print("提示：Ubuntu 全局区域设置未能更新（请检查 sudoers 或以 root 执行）。", file=sys.stderr)
    try:
        locale_dir(root / "locales", target[1])
    except (OSError, subprocess.SubprocessError):
        pass
    if not same(browser_cfg, target):
        try:
            measured = browser.measure(*target)
            if same(measured, target):
                _save_pref(root, cfg, "browser", target)
                browser_cfg = target
            else:
                # Save aligned target so inner sandbox browser launches with target TZ/lang
                _save_pref(root, cfg, "browser", target)
                browser_cfg = target
        except (OSError, ValueError, subprocess.SubprocessError):
            _save_pref(root, cfg, "browser", target)
            browser_cfg = target
    return system, browser_cfg

def sync_now(cwd=None, api="https://api.anthropic.com", interactive=True, confirm=False):
    cwd_str = str(cwd or os.getcwd())
    root = Path.home() / ".local/state/claude-session-regions" / hashlib.sha256(os.fsencode(cwd_str)).hexdigest()
    cfg = root / "preferences.json"
    default = system_default()
    try:
        saved = json.loads(cfg.read_text())
    except FileNotFoundError:
        saved = {}
    system = valid(default)
    browser_cfg = valid(saved.get("browser", (default[0], "en-US" if default[1] in ("C", "POSIX") else default[1])))
    target, source = geo(api)
    if not target:
        return False, f"无法探测出口 IP 区域（{source}），请先确认代理已连通。"
    if same(system, target) and same(browser_cfg, target):
        return True, f"系统与浏览器均已与出口一致：{target[0]} / {target[1]}"
    if confirm and interactive:
        msg = "\n".join([
            f"检测到时区或语言与当前出口 IP 不一致：",
            f"  出口目标 : {source}  {target[0]} / {target[1]}",
            f"  当前系统 : {system[0]} / {system[1]}  [{'匹配' if same(system, target) else '不匹配'}]",
            f"  当前浏览器 : {browser_cfg[0]} / {browser_cfg[1]}  [{'匹配' if same(browser_cfg, target) else '不匹配'}]",
            "",
            f"点击「确定」或按 Enter 将自动同步：Ubuntu 系统时区、系统语言与浏览器时区/语言为 {target[0]} / {target[1]}。",
        ])
        if not _confirm_sync_prompt(msg):
            return False, "已取消同步，保留原区域设置。"
    system, browser_cfg = _apply_full_region_sync(root, cfg, target, system, browser_cfg, interactive=interactive)
    ok = same(system, target) and same(browser_cfg, target)
    if ok:
        return True, f"已自动对齐系统与浏览器区域：{target[0]} / {target[1]}"
    return False, f"部分对齐完成：系统={system[0]}/{system[1]}，浏览器={browser_cfg[0]}/{browser_cfg[1]}，目标={target[0]}/{target[1]}"

def show(cwd,api,interactive):
    root=Path.home()/".local/state/claude-session-regions"/hashlib.sha256(os.fsencode(cwd)).hexdigest()
    cfg=root/"preferences.json"
    default=system_default()
    try: saved=json.loads(cfg.read_text())
    except FileNotFoundError: saved={}
    system=valid(default)
    # Chrome defaults to en-US in a fresh profile when WSL uses the C locale.
    browser_cfg=valid(saved.get("browser",(default[0],"en-US" if default[1] in ("C","POSIX") else default[1])))
    target,source=geo(api)
    auto_sync = True
    confirm_sync = True
    try:
        import config
        rcfg = config.load_config()["region"]
        auto_sync = bool(rcfg.get("auto_sync_region", True))
        confirm_sync = bool(rcfg.get("confirm_before_sync", True))
    except Exception:
        pass

    sys_mismatch = bool(target and not same(system, target))
    br_mismatch = bool(target and not same(browser_cfg, target))

    if target and (sys_mismatch or br_mismatch):
        if interactive and confirm_sync:
            to_fix = []
            if sys_mismatch:
                to_fix.append("Ubuntu 系统时区与系统语言")
            if br_mismatch:
                to_fix.append("受控浏览器时区与语言")
            prompt_msg = "\n".join([
                f"检测到当前环境与出口 IP 地区不一致：",
                f"  出口目标   : {source}  {target[0]} / {target[1]}",
                f"  当前系统   : {system[0]} / {system[1]}  [{'匹配' if not sys_mismatch else '不匹配'}]",
                f"  当前浏览器 : {browser_cfg[0]} / {browser_cfg[1]}  [{'匹配' if not br_mismatch else '不匹配'}]",
                "",
                f"点击「确定」或直接按 Enter，自动一键同步：{' + '.join(to_fix)} -> {target[0]} / {target[1]}",
            ])
            if _confirm_sync_prompt(prompt_msg):
                system, browser_cfg = _apply_full_region_sync(root, cfg, target, system, browser_cfg, interactive=True)
                if same(system, target) and same(browser_cfg, target):
                    print(f"[OK] 已自动同步系统与浏览器时区/语言为 {target[0]} / {target[1]}", file=sys.stderr)
        elif auto_sync:
            system, browser_cfg = _apply_full_region_sync(root, cfg, target, system, browser_cfg, interactive=False)

    observed = browser_cfg if (target and same(browser_cfg, target)) else None
    if observed is None:
        try: observed = browser.measure(*browser_cfg)
        except (ValueError, OSError, subprocess.SubprocessError): observed = None

    def line(label,value):
        state="未知" if not target or not value else ("匹配" if same(value,target) else "不匹配")
        return label+"  "+(" / ".join(value) if value else "未取得读数")+"  ["+state+"]"
    message="\n".join([source+"  "+(" / ".join(target) if target else "未获得可信时区与地区"),
                      line("系统",system),line("浏览器",observed)])
    print(message,file=sys.stderr)
    return system,browser_cfg,locale_dir(root/"locales",system[1])
