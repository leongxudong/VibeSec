# Synthetic scanner fixture. Do not execute.
import subprocess

def greet():
    subprocess.run(["echo", "hello"], check=True)
