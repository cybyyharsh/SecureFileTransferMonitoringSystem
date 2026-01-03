import time
import hashlib
import logging
import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

LOG_FILE = "../logs/file_activity.log"
SENSITIVE_FILE = "../config/sensitive_paths.txt"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(message)s"
)

def load_sensitive_paths():
    with open(SENSITIVE_FILE, "r") as f:
        return [line.strip() for line in f.readlines() if line.strip()]

SENSITIVE_PATHS = load_sensitive_paths()

def calculate_hash(file_path):
    try:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return "HASH_FAILED"

class MonitorHandler(FileSystemEventHandler):

    def on_created(self, event):
        if not event.is_directory:
            self.process_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_event("MODIFIED", event.src_path)

    def on_moved(self, event):
        self.process_event("MOVED", event.dest_path)

    def process_event(self, action, path):
        sensitive = any(path.startswith(s) for s in SENSITIVE_PATHS)
        file_hash = calculate_hash(path)

        if sensitive:
            logging.warning(f"ALERT | {action} | Sensitive File | {path} | HASH={file_hash}")
            print(f"[ALERT] Sensitive file activity detected: {path}")
        else:
            logging.info(f"{action} | {path} | HASH={file_hash}")

if __name__ == "__main__":
    WATCH_PATH = "/home/kali"
    observer = Observer()
    observer.schedule(MonitorHandler(), WATCH_PATH, recursive=True)
    observer.start()

    print("[+] Secure File Transfer Monitoring Started")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()
