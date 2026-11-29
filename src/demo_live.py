"""
Live demo, run by `make` (Docker must already be up; the Makefile starts it).

Against Juice Shop behind nginx on localhost:8080:
  1. Juice Shop opens in the browser and Telegram opens beside it,
  2. Locust starts 5 benign shoppers in the background,
  3. the directory scan runs, then the brute-force login,
  4. Locust is stopped.
The agent container reads nginx's log and sends the alerts to Telegram
(or prints them: `docker compose logs agent`).

    python src/demo_live.py
"""
import os
import subprocess
import sys
import time
import webbrowser

import requests

from agent.main import load_env   # reads .env the same way the agent does

TARGET = "http://localhost:8080"
DEMO_TRUTH = "data/demo_ground_truth.jsonl"   # keeps data/ground_truth.jsonl (the dataset's labels) clean


def wait_for_site(timeout=180):
    """Juice Shop takes a while to start after `docker compose up`."""
    print(f"Waiting for Juice Shop on {TARGET} ...")
    end = time.time() + timeout
    while time.time() < end:
        try:
            if requests.get(TARGET, timeout=5).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(3)
    sys.exit("Juice Shop did not come up. Is Docker Desktop running?")


def bot_username():
    """The alert bot's @name, asked from Telegram (None if there's no token or no answer)."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        return None
    try:
        reply = requests.get(f"https://api.telegram.org/bot{token}/getMe", timeout=5)
        return reply.json()["result"]["username"]
    except (requests.RequestException, ValueError, KeyError):
        return None


def open_windows():
    """Juice Shop in the browser, and the alerts chat (the chat with the bot) in Telegram."""
    webbrowser.open(TARGET)
    name = bot_username()
    app = f"tg://resolve?domain={name}" if name else "tg://"
    web = f"https://t.me/{name}" if name else "https://web.telegram.org/"
    try:
        os.startfile(app)                      # Telegram Desktop (Windows)
    except (AttributeError, OSError):          # not Windows, or no Telegram app installed
        webbrowser.open(web)


def attack(script):
    subprocess.run([sys.executable, script, "--ground-truth", DEMO_TRUTH], check=True)


def main():
    load_env()
    wait_for_site()
    open_windows()
    print("\n=== Benign traffic: Locust, 5 shoppers ===")
    locust = subprocess.Popen([sys.executable, "-m", "locust", "-f", "src/traffic/locust_benign.py",
                               "--host", TARGET, "--headless", "-u", "5", "-r", "1", "--only-summary"])
    try:
        time.sleep(10)                     # normal traffic first, so the attacks stand out against it
        print("\n=== ATTACK 1: directory scan (expect: medium alert, Notify developer) ===")
        attack("src/attacks/dir_scan.py")
        time.sleep(5)                      # give the agent time to alert before the next attack
        print("\n=== ATTACK 2: brute-force login (expect: high, then critical once the password works) ===")
        attack("src/attacks/brute_force.py")
        time.sleep(5)
    finally:
        locust.terminate()
        locust.wait()
    print("\nDone. Alerts are in Telegram, or run: docker compose logs agent")


if __name__ == "__main__":
    main()
