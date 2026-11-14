"""Platform-specific helper commands (CA trust, browser launch).

Specter is cross-platform (Python + Ollama). Only these operator-run commands
differ by OS, so they are generated for whatever platform Specter runs on.
"""
from __future__ import annotations

import platform
from pathlib import Path


def system() -> str:
    return platform.system()  # 'Darwin' | 'Windows' | 'Linux'


def chrome_launch_cmd(data_dir: Path, host: str, port: int) -> str:
    """A Chrome launch that proxies loopback (strips the built-in bypass)."""
    prof = f"{data_dir}/chrome"
    bypass = '--proxy-bypass-list="<-loopback>"'
    s = system()
    if s == "Darwin":
        return (f'/Applications/Google\\ Chrome.app/Contents/MacOS/Google\\ Chrome '
                f'--user-data-dir="{prof}" --proxy-server="{host}:{port}" {bypass}')
    if s == "Windows":
        profw = str(prof).replace("/", "\\")
        return (f'"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" '
                f'--user-data-dir="{profw}" --proxy-server="{host}:{port}" {bypass}')
    return (f'google-chrome --user-data-dir="{prof}" '
            f'--proxy-server="{host}:{port}" {bypass}')


def ca_trust_instructions(ca_dir: Path, cert: Path, cn: str) -> str:
    s = system()
    if s == "Darwin":
        return f"""Specter CA generated at:
  {ca_dir}

Trust it (single-line commands; Chrome, Safari, and Edge use the System keychain):
  macOS, all users (sudo):
    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "{cert}"
  macOS, just you (no sudo):
    security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db "{cert}"
  Firefox (own store): Settings > Privacy & Security > Certificates > View
    Certificates > Authorities > Import > {cert} and trust it for websites.

Remove when done:
  sudo security delete-certificate -c "{cn}" /Library/Keychains/System.keychain
"""
    if s == "Windows":
        certw = str(cert).replace("/", "\\")
        return f"""Specter CA generated at:
  {ca_dir}

Trust it (Chrome and Edge use the Windows Root store):
  Current user (no admin):
    certutil -addstore -user Root "{certw}"
  All users (run the terminal as Administrator):
    certutil -addstore -f Root "{certw}"
  Firefox (own store): Settings > Privacy & Security > Certificates > View
    Certificates > Authorities > Import > {certw} and trust it for websites.

Remove when done:
  certutil -delstore -user Root "{cn}"
"""
    # Linux
    return f"""Specter CA generated at:
  {ca_dir}

Trust it:
  Chrome/Chromium (per-user NSS db; needs libnss3-tools):
    certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Specter" -i "{cert}"
  System-wide (Debian/Ubuntu):
    sudo cp "{cert}" /usr/local/share/ca-certificates/specter.crt && sudo update-ca-certificates
  Firefox (own store): Settings > Privacy & Security > Certificates > View
    Certificates > Authorities > Import > {cert} and trust it for websites.

Remove (Chrome NSS):
  certutil -d sql:$HOME/.pki/nssdb -D -n "Specter"
"""
