"""Local process heartbeat and user event markers; optional Pythonista notifications."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
import time


class Monitor:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def log(self, kind, **data):
        now = datetime.now(timezone.utc)
        row = {"ts": now.isoformat(), "epoch_ms": int(now.timestamp()*1000),
               "monotonic_ns": time.monotonic_ns(), "type": kind, "data": data}
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def heartbeat(self, interval):
        number=0
        while not self.stop.wait(interval):
            number += 1
            self.log("HEARTBEAT", count=number, interval_s=interval)

    def mark(self, label):
        self.log("MARKER", label=label)


def ios_observers(monitor):
    """Register notifications for the Pythonista host app only. Requires iOS."""
    from objc_util import ObjCClass, ObjCBlock
    import ctypes
    center=ObjCClass("NSNotificationCenter").defaultCenter()
    observers=[]
    events={"UIApplicationDidReceiveMemoryWarningNotification":"MEMORY_WARNING",
            "UIApplicationDidEnterBackgroundNotification":"APP_BACKGROUND",
            "UIApplicationWillEnterForegroundNotification":"APP_FOREGROUND",
            "UIApplicationDidBecomeActiveNotification":"APP_ACTIVE",
            "UIApplicationWillResignActiveNotification":"APP_RESIGN_ACTIVE"}
    for notification, kind in events.items():
        def callback(_block, _notification, kind=kind):
            monitor.log(kind)
        block=ObjCBlock(callback, restype=None, argtypes=[ctypes.c_void_p,ctypes.c_void_p])
        observer=center.addObserverForName_object_queue_usingBlock_(notification,None,None,block)
        observers.append((observer,block))
    return center,observers


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--interval",type=float,default=5)
    p.add_argument("--ios",action="store_true")
    a=p.parse_args()
    if a.interval<=0:p.error("Positive interval required")
    with a.output.open("x"):pass
    m=Monitor(a.output)
    observers=None
    if a.ios:
        try:observers=ios_observers(m)
        except ImportError:p.error("--ios requires Pythonista objc_util")
    m.log("MONITOR_START")
    t=threading.Thread(target=m.heartbeat,args=(a.interval,),daemon=True);t.start()
    try:
        print("Enter markers; EOF or Ctrl+C stops.")
        while True:
            label=input().strip()
            if label:m.mark(label)
    except (EOFError,KeyboardInterrupt):pass
    finally:
        m.stop.set();t.join()
        if observers:
            center,items=observers
            for observer,_ in items:center.removeObserver_(observer)
        m.log("MONITOR_STOP")


if __name__=="__main__":main()
