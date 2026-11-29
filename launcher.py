"""
CyberTool Native Windows Launcher
Launches the Streamlit application and automatically opens the user's default browser.
"""

import os
import sys
import shutil
import subprocess
import time
import webbrowser


def get_base_dir():
    """Gets the application directory whether running as script or frozen exe."""
    if getattr(sys, "frozen", False):
        # Running as compiled .exe
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def find_python():
    """Finds the Python interpreter on the system."""
    # 1. If not frozen, use current python
    if not getattr(sys, "frozen", False):
        return sys.executable

    # 2. Check PATH
    for cmd in ["python", "python3", "py"]:
        path = shutil.which(cmd)
        if path:
            return path

    # 3. Check AppData Local Programs
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        py_dir = os.path.join(local_app, "Programs", "Python")
        if os.path.exists(py_dir):
            for folder in sorted(os.listdir(py_dir), reverse=True):
                cand = os.path.join(py_dir, folder, "python.exe")
                if os.path.exists(cand):
                    return cand

    # 4. Check Program Files
    for pf_var in ["ProgramFiles", "ProgramFiles(x86)"]:
        pf = os.environ.get(pf_var, "")
        if pf:
            py_dir = os.path.join(pf, "Python")
            if os.path.exists(py_dir):
                for folder in sorted(os.listdir(py_dir), reverse=True):
                    cand = os.path.join(py_dir, folder, "python.exe")
                    if os.path.exists(cand):
                        return cand

    return "python"


def main():
    base_dir = get_base_dir()
    app_path = os.path.join(base_dir, "ui", "app.py")

    print("=" * 65)
    print("      🛡️  CYBERTOOL - RECONNAISSANCE & SECURITY AUDIT")
    print("=" * 65)
    print(f"\n[*] Application directory: {base_dir}")

    if not os.path.exists(app_path):
        print(f"[!] Error: Cannot find '{app_path}'")
        print("[!] Please ensure CyberTool.exe is located in the Cybertool directory.")
        input("\nPress Enter to exit...")
        sys.exit(1)

    py_exe = find_python()
    print(f"[*] Using Python: {py_exe}")
    print("[*] Launching Streamlit web service...")

    cmd = [
        py_exe,
        "-m",
        "streamlit",
        "run",
        app_path,
        "--server.headless=true",
        "--server.port=8501",
        "--browser.serverAddress=localhost",
        "--theme.base=dark"
    ]

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=base_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
    except Exception as e:
        print(f"[!] Failed to start Streamlit: {e}")
        input("\nPress Enter to exit...")
        sys.exit(1)

    # Wait briefly and launch browser
    print("[*] Starting local dashboard at http://localhost:8501 ...")
    time.sleep(2.5)
    webbrowser.open("http://localhost:8501")

    print("\n" + "-" * 65)
    print(" [✓] CyberTool is now running at: http://localhost:8501")
    print(" [✓] Press Ctrl+C in this terminal window to stop the application.")
    print("-" * 65 + "\n")

    try:
        # Stream logs from Streamlit
        for line in proc.stdout:
            print(line, end="")
        proc.wait()
    except KeyboardInterrupt:
        print("\n[*] Shutting down CyberTool...")
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        print("[*] CyberTool stopped.")


if __name__ == "__main__":
    main()
