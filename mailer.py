#!/usr/bin/env python3
import argparse
import configparser
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage

CONFIG_PATH = "/usr/local/etc/ops-mailer.conf"


def load_config(path: str) -> dict:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Config not found: {path}")
    cfg = configparser.ConfigParser(interpolation=None)
    read_files = cfg.read(path, encoding="utf-8")
    if not read_files or "smtp" not in cfg:
        raise ValueError(f"Invalid or unreadable [smtp] section in {path}")
    smtp = cfg["smtp"]
    return {
        "host": smtp["host"].strip(),
        "port": smtp.getint("port", fallback=587),
        "user": smtp["user"].strip(),
        "password": smtp["password"],
        "sender": smtp["sender"].strip(),
        "insecure_tls": smtp.getboolean("insecure_tls", fallback=False),
        "security": smtp.get("security", fallback="auto").strip().lower(),
    }


def resolve_security(port: int, security: str) -> str:
    if security in ("auto", ""):
        if port == 465:
            return "tls"
        if port == 25:
            return "smtp"
        return "starttls"
    if security not in ("smtp", "starttls", "tls"):
        raise ValueError(f"Unsupported security mode: {security}")
    return security


def send_mail(
    conf: dict,
    recipients: list[str],
    subject: str,
    body: str,
    security: str | None = None,
) -> None:

    if not recipients:
        raise ValueError("No valid recipients")

    msg = EmailMessage()
    msg["From"] = conf["sender"]
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body)

    context = (
        ssl._create_unverified_context()
        if conf["insecure_tls"]
        else ssl.create_default_context()
    )

    resolved = resolve_security(
        conf["port"],
        security if security is not None else conf["security"],
    )

    if resolved == "tls":
        with smtplib.SMTP_SSL(conf["host"], conf["port"], timeout=15, context=context) as s:
            if conf["user"]:
                s.login(conf["user"], conf["password"])
            s.send_message(msg, from_addr=conf["sender"], to_addrs=recipients)
    elif resolved == "starttls":
        with smtplib.SMTP(conf["host"], conf["port"], timeout=15) as s:
            s.ehlo()
            s.starttls(context=context)
            s.ehlo()
            if conf["user"]:
                s.login(conf["user"], conf["password"])
            s.send_message(msg, from_addr=conf["sender"], to_addrs=recipients)
    else:  # smtp (plain)
        with smtplib.SMTP(conf["host"], conf["port"], timeout=15) as s:
            s.ehlo()
            if conf["user"]:
                s.login(conf["user"], conf["password"])
            s.send_message(msg, from_addr=conf["sender"], to_addrs=recipients)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--to", required=True)
    parser.add_argument("--subject", default="")
    parser.add_argument("--config", default=CONFIG_PATH)
    parser.add_argument(
        "--security",
        choices=["auto", "smtp", "starttls", "tls"],
        default=None,
        help="Transport security mode (overrides config)",
    )
    args = parser.parse_args()

    conf = load_config(args.config)
    body = sys.stdin.read()

    recipients = [r.strip() for r in args.to.split(",") if r.strip()]
    if not recipients:
        raise ValueError("No valid recipients in --to")

    send_mail(
        conf=conf,
        recipients=recipients,
        subject=args.subject,
        body=body,
        security=args.security,
    )


if __name__ == "__main__":
    main()
