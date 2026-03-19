import os
import sys
import subprocess
import time
from pathlib import Path

def main():
    root_dir = Path(__file__).parent.absolute()
    backend_dir = root_dir / "backend"
    frontend_dir = root_dir / "frontend"

    print("=" * 50)
    print("spyUSB - Installation and Runner Script")
    print("=" * 50)

    # Determine backend Python executable (use venv if available)
    venv_python = backend_dir / "venv" / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    python_exe = str(venv_python) if venv_python.exists() else sys.executable
    
    if venv_python.exists():
        print(f"\n[i] Using virtual environment Python: {python_exe}")
    else:
        print(f"\n[!] Warning: venv not found. Using system Python: {python_exe}")

    # 1. Install Backend Requirements
    print("\n[+] Installing Backend Dependencies...")
    subprocess.run([python_exe, "-m", "pip", "install", "-r", "requirements.txt"], cwd=backend_dir, check=True)

    # 2. Install Frontend Requirements
    print("\n[+] Installing Frontend Dependencies...")
    npm_cmd = "npm.cmd" if os.name == "nt" else "npm"
    subprocess.run([npm_cmd, "install", "--legacy-peer-deps"], cwd=frontend_dir, check=True)

    print("\n[+] Starting Servers...")
    # 3. Start Backend
    backend_process = subprocess.Popen([python_exe, "server.py"], cwd=backend_dir)
    print(" -> Backend server started (Port 8000)")

    # 4. Start Frontend
    # Use npm start to launch the development server
    frontend_process = subprocess.Popen([npm_cmd, "start"], cwd=frontend_dir)
    print(" -> Frontend server started (Port 3000)")

    print("\n" + "=" * 50)
    print("[!] Both servers are running.")
    print("[!] Press Ctrl+C at any time to stop both servers gracefully.")
    print("=" * 50 + "\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Shutting down servers gracefully...")
        backend_process.terminate()
        frontend_process.terminate()
        backend_process.wait()
        frontend_process.wait()
        print("[+] Both servers stopped correctly. Goodbye.")

if __name__ == "__main__":
    main()
