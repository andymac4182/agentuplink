"""Touch a temporary native stack through nested C callbacks."""
import ctypes
import sys
import threading

threading.stack_size(2 * 1024 * 1024)
entered = threading.Event()
release = threading.Event()

@ctypes.CFUNCTYPE(None, ctypes.c_int)
def native_frames(remaining):
    if remaining == 0:
        entered.set()
        release.wait(8)
    else:
        native_frames(remaining - 1)

print("ready", flush=True)
sys.stdin.readline()
worker = threading.Thread(target=native_frames, args=(96,))
worker.start()
if not entered.wait(5):
    raise RuntimeError("helper did not reach the nested stack")
print("touched", flush=True)
sys.stdin.readline()
release.set()
worker.join(5)
if worker.is_alive():
    raise RuntimeError("helper did not exit after release")
print("joined", flush=True)
sys.stdin.readline()
