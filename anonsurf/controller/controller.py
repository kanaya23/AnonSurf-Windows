import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from .. import rel_path

DIR_HERE = os.path.abspath(os.path.dirname(__file__))
DIR_TOR_DATA = os.path.join(os.path.expanduser("~"), "._tor_data")
DEFAULT_PORT = 10080


class Tor(object):

    _EXECUTOR = ThreadPoolExecutor(max_workers=2)

    def __init__(self):
        """
        Creates a Tor proxy controller instance.
        """
        self.port = DEFAULT_PORT
        self.control_port = DEFAULT_PORT + 1
        self.dns_port = DEFAULT_PORT + 2
        self.http_tunnel_port = DEFAULT_PORT + 3

        bin_folder = "win32" if sys.platform == "win32" else "linux"
        bin_name = "tor.exe" if sys.platform == "win32" else "tor"
        self.binary_path = rel_path(f"bin/{bin_folder}/{bin_name}")

        self.process = None
        self.status_bootstrap = 0
        self.debug = False
        self.exception = None
        self.running = False

    def create_config(self, **extra_settings):
        # Tor on Windows requires forward slashes in DataDirectory path
        clean_data_dir = DIR_TOR_DATA.replace("\\", "/")
        settings = dict(
            socks_port=self.port,
            http_tunnel_port=self.http_tunnel_port,
            control_port=self.control_port,
            dns_port=self.dns_port,
            new_circuit_period=15,
            cookie_authentication=1,
            enforce_distinct_subnets=0,
            data_directory=f'"{clean_data_dir}"',
        )
        settings.update(extra_settings)
        config_str = ""
        for key, value in settings.items():
            key = "".join(k.capitalize() for k in key.split("_"))
            if isinstance(value, (str, int)):
                config_str += f"{key} {value}\n"
            elif isinstance(value, (list, tuple)):
                for val in value:
                    config_str += f"{key} {val}\n"
        return config_str

    def is_running(self):
        self.running = False
        if self.process:
            self.running = (self.process.poll() is None)
        return self.running

    def start_nonblocking(self):
        self._EXECUTOR.submit(self.start)

    def start(self):
        """
        Starts Tor proxy process and monitors bootstrapping until 100% or error.
        """
        pattern_get_bootstrap_percent = re.compile(r"Bootstrapped ([0-9]+)%")
        self.exception = None
        self.status_bootstrap = 0

        def set_status(message):
            if self.debug:
                print(message, end="")
            match = pattern_get_bootstrap_percent.search(message)
            if match:
                self.status_bootstrap = int(match.group(1))

        try:
            os.makedirs(DIR_TOR_DATA, exist_ok=True)
            if sys.platform != "win32" and os.path.exists(self.binary_path):
                try:
                    os.chmod(self.binary_path, 0o755)
                except OSError:
                    pass
        except OSError as e:
            self.exception = e
            return False

        if not os.path.exists(self.binary_path):
            self.exception = FileNotFoundError(f"Tor binary not found at: {self.binary_path}")
            return False

        self.process = None

        try:
            si = None
            if hasattr(subprocess, "STARTUPINFO"):
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW

            self.process = subprocess.Popen(
                [
                    self.binary_path,
                    "__OwningControllerProcess",
                    str(os.getpid()),
                    "-f",
                    "-",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                startupinfo=si,
                env=os.environ,
            )

            torrc = self.create_config()
            self.process.stdin.write(torrc.encode("utf-8"))
            self.process.stdin.close()

            while self.status_bootstrap < 100:
                # Check if process terminated prematurely
                if self.process.poll() is not None:
                    err_output = ""
                    if self.process.stderr:
                        try:
                            err_output = self.process.stderr.read().decode("utf-8", errors="replace").strip()
                        except Exception:
                            pass
                    exit_code = self.process.returncode
                    raise RuntimeError(f"Tor process terminated with exit code {exit_code}. {err_output}")

                raw_line = self.process.stdout.readline()
                if not raw_line:
                    # EOF reached
                    if self.process.poll() is not None:
                        raise RuntimeError(f"Tor closed output stream and exited with code {self.process.returncode}")
                    continue

                message = raw_line.decode("utf-8", errors="replace")
                set_status(message)

        except Exception as e:
            if self.process:
                try:
                    self.process.kill()
                    self.process.wait(timeout=2)
                except Exception:
                    pass
            self.exception = e
            self.running = False
            return False

        self.running = self.is_running()
        return self.running

    def stop(self):
        """
        Stops Tor proxy process gracefully.
        """
        if self.is_running():
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
            except Exception:
                try:
                    self.process.kill()
                    self.process.wait(timeout=3)
                except Exception:
                    pass
            self.status_bootstrap = 0
            self.running = False
        return not self.is_running()

    def __repr__(self):
        return "<{0.__class__.__name__}(running: {0.running}, bootstrapped: {0.status_bootstrap}%)>".format(
            self
        )
