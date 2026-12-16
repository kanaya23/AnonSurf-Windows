import atexit
import os
import sys
import time
from concurrent import futures

try:
    import FreeSimpleGUI as sg
except ImportError:
    try:
        import PySimpleGUI as sg
    except ImportError:
        raise ImportError(
            "Neither FreeSimpleGUI nor PySimpleGUI is installed.\n"
            "Please install FreeSimpleGUI via: pip install FreeSimpleGUI"
        )

from .. import rel_path
from ..controller.controller import Tor
from ..system_proxy import set_system_proxy

PROXY = Tor()
EXECUTOR = futures.ThreadPoolExecutor(max_workers=4)

IMG_IDLE = rel_path("gui/res/gfx_mode_disabled.gif")
IMG_RUNNING = rel_path("gui/res/gfx_mode_enabled.gif")
ICON_FILE = rel_path("gui/res/app.ico")

BUTTON_DISABLED_COLOR = ("#F5F7FA", "#323133")
BUTTON_ENABLED_COLOR = ("#FFFFFF", "#3C3B3D")
BUTTON_BOOTSTRAPPING_COLOR = ("#323133", "#E6E9ED")


def _global_cleanup():
    """
    Guarantees Windows system proxy is disabled and Tor process is stopped
    under any exit condition (normal exit, exception, SIGTERM, crash).
    """
    try:
        set_system_proxy(PROXY, enabled=False)
    except Exception:
        pass
    try:
        if PROXY.is_running():
            PROXY.stop()
    except Exception:
        pass


atexit.register(_global_cleanup)


def start_gui():
    try:
        sg.theme("topanga")
    except Exception:
        pass

    window_icon = ICON_FILE if os.path.exists(ICON_FILE) else None

    E_MAIN_PROGRESS_BAR = sg.ProgressBar(
        max_value=100,
        key="key_progress",
        orientation="h",
        pad=[(0, 0), (10, 10)],
        size=(50, 10),
        bar_color=("#52df0a", "#FF0000"),
    )
    E_MAIN_BUTTON_START = sg.Button(
        "{0: ^30s}".format("Disabled | Click to Start"),
        key="key_button_start",
        size=(50, 1),
        pad=[(50, 50), (10, 10)],
        button_color=BUTTON_DISABLED_COLOR,
    )

    image_kwargs = {"pad": [(0, 0), (10, 10)], "background_color": "#e8e8e8"}
    if os.path.exists(IMG_IDLE):
        image_kwargs["filename"] = IMG_IDLE
    E_MAIN_IMAGE = sg.Image(**image_kwargs)

    L_MAIN_WINDOW_LAYOUT = [
        [E_MAIN_IMAGE],
        [E_MAIN_PROGRESS_BAR],
        [E_MAIN_BUTTON_START],
    ]

    P_MAIN_WINDOW = sg.Window(
        "AnonSurf Windows v1.0",
        L_MAIN_WINDOW_LAYOUT,
        icon=window_icon,
        background_color="#e8e8e8",
        size=(340, 220),
        auto_size_buttons=False,
        auto_size_text=False,
        font="Arial 11",
        default_button_element_size=(15, 1),
        element_padding=(0, 0),
        element_justification="center",
        text_justification="center",
        margins=(0, 0),
        finalize=True,
    )

    try:
        while True:
            event, values = P_MAIN_WINDOW.read(50)

            if event is None or event == "Exit":
                break

            # Update animated banner if images exist
            if os.path.exists(IMG_IDLE) and os.path.exists(IMG_RUNNING):
                try:
                    if not PROXY.is_running():
                        E_MAIN_IMAGE.update_animation(
                            source=IMG_IDLE, time_between_frames=100
                        )
                    else:
                        E_MAIN_IMAGE.update_animation(
                            source=IMG_RUNNING, time_between_frames=25
                        )
                except Exception:
                    pass

            if event == "key_button_start":
                if not PROXY.is_running():
                    # --- STARTING TOR PROXY ---
                    E_MAIN_BUTTON_START.update(
                        disabled=True,
                        text="{0: ^30s}".format("Bootstrapping: 0 %"),
                        button_color=BUTTON_BOOTSTRAPPING_COLOR,
                        disabled_button_color=BUTTON_BOOTSTRAPPING_COLOR,
                    )
                    P_MAIN_WINDOW["key_progress"].update_bar(0)

                    EXECUTOR.submit(PROXY.start)

                    user_aborted = False
                    while PROXY.status_bootstrap < 100 and not PROXY.exception:
                        ev, _ = P_MAIN_WINDOW.read(50)
                        if ev is None or ev == "Exit":
                            user_aborted = True
                            break

                        pct = PROXY.status_bootstrap
                        P_MAIN_WINDOW["key_progress"].update_bar(pct)
                        E_MAIN_BUTTON_START.update(
                            text="{0: ^30s}".format(f"Bootstrapping: {pct} %")
                        )

                        if os.path.exists(IMG_IDLE):
                            try:
                                E_MAIN_IMAGE.update_animation(
                                    source=IMG_IDLE, time_between_frames=50
                                )
                            except Exception:
                                pass

                    if user_aborted:
                        PROXY.stop()
                        set_system_proxy(PROXY, enabled=False)
                        break

                    if PROXY.exception or not PROXY.is_running():
                        err_msg = str(PROXY.exception or "Tor process died unexpectedly.")
                        print(f"Error starting Tor: {err_msg}")
                        PROXY.stop()
                        set_system_proxy(PROXY, enabled=False)

                        P_MAIN_WINDOW["key_progress"].update_bar(0)
                        E_MAIN_BUTTON_START.update(
                            disabled=False,
                            text="{0: ^30s}".format("Failed | Click to Retry"),
                            button_color=BUTTON_DISABLED_COLOR,
                        )
                        sg.popup_error(
                            f"Failed to start Tor proxy:\n\n{err_msg}",
                            title="AnonSurf Error",
                        )
                        continue

                    # Successfully bootstrapped! Enable system proxy
                    E_MAIN_BUTTON_START.update(
                        disabled=True, text="Setting Windows proxy..."
                    )
                    P_MAIN_WINDOW["key_progress"].update_bar(100)

                    set_system_proxy(PROXY, enabled=True)

                    E_MAIN_BUTTON_START.update(
                        disabled=False,
                        text="{0: ^30s}".format("Enabled | Click to Disable"),
                        button_color=BUTTON_ENABLED_COLOR,
                    )

                elif PROXY.is_running():
                    # --- STOPPING TOR PROXY ---
                    E_MAIN_BUTTON_START.update(
                        disabled=True,
                        text="{0: ^30s}".format("Shutting down..."),
                        button_color=BUTTON_BOOTSTRAPPING_COLOR,
                        disabled_button_color=BUTTON_BOOTSTRAPPING_COLOR,
                    )

                    set_system_proxy(PROXY, enabled=False)
                    PROXY.stop()

                    P_MAIN_WINDOW["key_progress"].update_bar(0)
                    E_MAIN_BUTTON_START.update(
                        disabled=False,
                        text="{0: ^30s}".format("Disabled | Click to Start"),
                        button_color=BUTTON_DISABLED_COLOR,
                    )

    finally:
        # Safe exit cleanup
        P_MAIN_WINDOW.close()
        _global_cleanup()


if __name__ == "__main__":
    try:
        start_gui()
    finally:
        _global_cleanup()
