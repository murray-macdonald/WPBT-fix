from __future__ import annotations

import ctypes  # Import ctypes so the program can call the Windows API to test elevation.
import sys  # Import sys so the program can detect the current operating system and exit cleanly.

try:  # Start a protected import block because tkinter may be unavailable in minimal Python installs.
    import tkinter as tk  # Import tkinter so the program can build a native desktop GUI.
    from tkinter import messagebox  # Import messagebox so the program can show simple GUI errors when needed.
except ImportError:  # Catch the case where tkinter is unavailable.
    tk = None  # Store None so the program can fall back to console output instead of crashing at import time.
    messagebox = None  # Store None so the program can skip GUI dialogs when tkinter is unavailable.

try:  # Start a protected import block because winreg exists only on Windows.
    import winreg  # Import winreg so the program can read and write the Windows registry on Windows systems.
except ImportError:  # Catch the non-Windows case where winreg is unavailable.
    winreg = None  # Store None so the program can fail gracefully later on unsupported platforms.

APP_TITLE = "WPBT Vulnerability Repair Tool"  # Define the application title shown in the window caption.
WPBT_REG_PATH = r"SYSTEM\CurrentControlSet\Control\Session Manager"  # Define the machine-wide registry path that contains the WPBT mitigation value.
WPBT_VALUE_NAME = "DisableWpbtExecution"  # Define the registry value name used to disable WPBT execution.
THEME_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"  # Define the current-user registry path that stores Windows app theme preferences.
THEME_VALUE_NAME = "AppsUseLightTheme"  # Define the value name that indicates whether apps should prefer light mode.
STATUS_VULNERABLE = "THIS MACHINE IS VULNERABLE TO WPBT ATTACKS"  # Define the exact vulnerable-state headline required by the specification.
STATUS_PROTECTED = "Your computer is already immune to WPBT attacks. Well done!"  # Define the exact protected-state headline required by the specification.
STATUS_UNKNOWN = "Unable to determine WPBT status."  # Define the exact unknown-state headline required by the specification.
INSTRUCTION_FIX = "Click the Fix button below."  # Define the exact instruction shown for an elevated vulnerable machine.
INSTRUCTION_ADMIN_REQUIRED = "Administrator privileges are required to apply the fix."  # Define the exact instruction shown when elevation is required.
INSTRUCTION_NOT_NEEDED = "No repair is needed."  # Define the exact instruction shown when the machine is already protected.
INSTRUCTION_STATUS_ERROR = "The fix cannot be applied until the status error is resolved."  # Define the exact instruction shown for an elevated unknown/error state.


def is_supported_windows_platform() -> bool:  # Define a helper that returns whether the program is running on Windows with winreg available.
    return sys.platform == "win32" and winreg is not None  # Return True only when the runtime is Windows and the Windows registry module is present.


def is_user_admin() -> bool:  # Define a helper that returns whether the current process is elevated.
    if not is_supported_windows_platform():  # Check whether the required Windows APIs are available before calling them.
        return False  # Treat unsupported platforms as non-admin because elevation is irrelevant there.
    try:  # Start a protected block because the Windows API call may fail on unusual systems.
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # Ask Windows whether this process has administrative rights and convert the result to True or False.
    except Exception:  # Catch any unexpected problem so the program does not crash during the privilege check.
        return False  # Treat any failure as not elevated because that is the safer behavior.


def get_windows_prefers_light_theme() -> bool:  # Define a helper that returns whether Windows prefers light mode for apps.
    if not is_supported_windows_platform():  # Check whether Windows registry access is available before trying to read the theme preference.
        return True  # Default to light theme on unsupported platforms so any fallback UI remains readable.
    try:  # Start a protected block because the theme registry key may not exist.
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, THEME_REG_PATH, 0, winreg.KEY_READ) as key:  # Open the current user's theme settings for reading.
            value, _ = winreg.QueryValueEx(key, THEME_VALUE_NAME)  # Read the AppsUseLightTheme value from the registry.
            return bool(value)  # Convert the numeric registry value into a Python boolean.
    except Exception:  # Catch missing keys or any other registry access error.
        return True  # Default to light theme so the interface remains readable.


def read_disable_wpbt_value():  # Define a helper that reads the DisableWpbtExecution value.
    if not is_supported_windows_platform():  # Check whether the program can access the Windows registry before proceeding.
        raise RuntimeError("Windows registry access is unavailable on this platform.")  # Raise a clear error because the WPBT status cannot be read here.
    try:  # Start a protected block because the value may not exist yet.
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WPBT_REG_PATH, 0, winreg.KEY_READ) as key:  # Open the machine-wide Session Manager key for reading.
            value, _ = winreg.QueryValueEx(key, WPBT_VALUE_NAME)  # Read the DisableWpbtExecution value from the registry.
            return int(value)  # Return the value as a normal Python integer.
    except FileNotFoundError:  # Catch the case where the value does not exist yet.
        return None  # Return None to indicate that the protection value is currently absent.
    except OSError as exc:  # Catch other registry access errors.
        raise RuntimeError(f"Unable to read registry value: {exc}") from exc  # Raise a clearer error message for the UI layer.


def write_disable_wpbt_value() -> None:  # Define a helper that writes the fix into the registry.
    if not is_supported_windows_platform():  # Check whether the program can access the Windows registry before attempting a write.
        raise RuntimeError("Windows registry access is unavailable on this platform.")  # Raise a clear error because the mitigation cannot be written here.
    try:  # Start a protected block because registry writes can fail.
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WPBT_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:  # Open the machine-wide Session Manager key for writing.
            winreg.SetValueEx(key, WPBT_VALUE_NAME, 0, winreg.REG_DWORD, 1)  # Write DisableWpbtExecution as a DWORD with value 1.
    except OSError as exc:  # Catch any registry write failure.
        raise RuntimeError(f"Unable to write registry value: {exc}") from exc  # Raise a clearer error message for the UI layer.


def get_wpbt_state() -> tuple[str, str, bool]:  # Define a helper that returns the headline status, raw value text, and whether the machine needs the fix.
    value = read_disable_wpbt_value()  # Read the current DisableWpbtExecution value.
    if value == 1:  # Check whether the protection value is already enabled.
        return STATUS_PROTECTED, "DisableWpbtExecution = 1", False  # Return the safe-state message, raw value text, and remediation flag.
    if value is None:  # Check whether the protection value is missing.
        return STATUS_VULNERABLE, "DisableWpbtExecution is not present", True  # Return the vulnerable-state message, raw value text, and remediation flag.
    return STATUS_VULNERABLE, f"DisableWpbtExecution = {value}", True  # Treat any non-1 value as vulnerable and display the raw value.


def show_platform_error_and_exit() -> None:  # Define a helper that shows the required non-Windows error and exits the program.
    message = f"{APP_TITLE} can only run on Windows."  # Prepare a clear unsupported-platform message.
    if tk is None or messagebox is None:  # Check whether tkinter is available before attempting to create a GUI dialog.
        print(message)  # Fall back to printing the message when the GUI toolkit is unavailable.
        raise SystemExit(1)  # Exit with a non-zero status because the platform is unsupported.
    try:  # Start a protected block because tkinter dialogs may fail in a headless context.
        root = tk.Tk()  # Create a temporary hidden root window so tkinter can display the error dialog.
        root.withdraw()  # Hide the temporary root window so only the error dialog is shown.
        messagebox.showerror(APP_TITLE, message, parent=root)  # Show the unsupported-platform message in a GUI dialog when possible.
        root.destroy()  # Destroy the temporary root window after the dialog closes.
    except Exception:  # Catch any dialog-initialization failure.
        print(message)  # Fall back to printing the message to the console.
    raise SystemExit(1)  # Exit with a non-zero status because the platform is unsupported.


class WpbtRepairApp:  # Define the main GUI application class.
    def __init__(self, root: tk.Tk) -> None:  # Define the constructor that builds the interface.
        self.root = root  # Store the root window on the instance for later use.
        self.root.title(APP_TITLE)  # Set the title bar text.
        self.root.resizable(False, False)  # Disable resizing so the dialog keeps a controlled layout.
        self.light_theme = get_windows_prefers_light_theme()  # Detect the user's preferred Windows app theme.
        self.colors = self._build_color_palette(self.light_theme)  # Build a simple color palette based on the detected theme.
        self.is_admin = is_user_admin()  # Determine whether the current process has administrative rights.
        self._configure_root()  # Apply basic root-window styling.
        self.outer_frame = tk.Frame(self.root, bg=self.colors["bg"], padx=20, pady=20)  # Create the main padded container.
        self.outer_frame.pack(fill="both", expand=True)  # Pack the main container so it fills the window.
        self.title_label = tk.Label(self.outer_frame, text=APP_TITLE, bg=self.colors["bg"], fg=self.colors["fg"], font=("Segoe UI", 16, "bold"), anchor="w", justify="left")  # Create the window header label.
        self.title_label.pack(fill="x", pady=(0, 14))  # Pack the header with space below it.
        self._build_main_view()  # Build the main content view.
        self.refresh_status()  # Populate the labels and buttons with the current system state.
        self.root.protocol("WM_DELETE_WINDOW", self.root.destroy)  # Make the window close button terminate the application.

    def _build_color_palette(self, light_theme: bool) -> dict[str, str]:  # Define a helper that returns theme-aware colors.
        if light_theme:  # Check whether the UI should use a light palette.
            return {"bg": "#f3f3f3", "panel": "#ffffff", "fg": "#111111", "muted": "#444444", "accent": "#0f6cbd", "button_fg": "#ffffff", "border": "#d0d0d0", "success": "#107c10", "error": "#c42b1c", "disabled_bg": "#e5e5e5", "disabled_fg": "#8a8a8a"}  # Return a light Windows-like color palette.
        return {"bg": "#202020", "panel": "#2b2b2b", "fg": "#f5f5f5", "muted": "#d0d0d0", "accent": "#4cc2ff", "button_fg": "#000000", "border": "#3a3a3a", "success": "#6ccb5f", "error": "#ff8c7a", "disabled_bg": "#3a3a3a", "disabled_fg": "#8d8d8d"}  # Return a dark Windows-like color palette.

    def _configure_root(self) -> None:  # Define a helper that configures the root window.
        self.root.configure(bg=self.colors["bg"])  # Set the window background color.
        self.root.geometry("760x350")  # Set a fixed starting size that fits the content comfortably.

    def _build_main_view(self) -> None:  # Define a helper that builds the main content panel.
        panel = tk.Frame(self.outer_frame, bg=self.colors["panel"], highlightbackground=self.colors["border"], highlightthickness=1, padx=16, pady=16)  # Create a bordered content panel.
        panel.pack(fill="both", expand=True)  # Pack the content panel so it fills the available area.
        self.wpbt_status_label = tk.Label(panel, text="Checking WPBT status...", bg=self.colors["panel"], fg=self.colors["fg"], font=("Segoe UI", 14, "bold"), anchor="w", justify="left", wraplength=680)  # Create the main headline status label.
        self.wpbt_status_label.pack(fill="x", pady=(0, 10))  # Pack the headline label with spacing below it.
        self.privilege_status_label = tk.Label(panel, text="Privilege level: Checking...", bg=self.colors["panel"], fg=self.colors["fg"], font=("Segoe UI", 11), anchor="w", justify="left")  # Create the privilege-status label.
        self.privilege_status_label.pack(fill="x", pady=(0, 8))  # Pack the privilege-status label with spacing below it.
        self.registry_value_label = tk.Label(panel, text="Registry value: Checking...", bg=self.colors["panel"], fg=self.colors["muted"], font=("Segoe UI", 10), anchor="w", justify="left", wraplength=680)  # Create the raw registry-value label.
        self.registry_value_label.pack(fill="x", pady=(0, 16))  # Pack the raw registry-value label with spacing below it.
        self.instruction_label = tk.Label(panel, text="", bg=self.colors["panel"], fg=self.colors["muted"], font=("Segoe UI", 11), wraplength=680, justify="left", anchor="w")  # Create the instruction line shown below the status.
        self.instruction_label.pack(fill="x", pady=(0, 18))  # Pack the instruction label with spacing below it.
        button_row = tk.Frame(panel, bg=self.colors["panel"])  # Create a container for the buttons.
        button_row.pack(fill="x")  # Pack the button row across the panel width.
        self.fix_button = tk.Button(button_row, text="Fix", command=self.apply_fix, state="disabled", bg=self.colors["accent"], fg=self.colors["button_fg"], activebackground=self.colors["accent"], activeforeground=self.colors["button_fg"], disabledforeground=self.colors["disabled_fg"], relief="flat", bd=0, padx=18, pady=8)  # Create the primary Fix button.
        self.fix_button.pack(side="right", padx=(8, 0))  # Pack the Fix button on the right.
        self.done_button = tk.Button(button_row, text="Done", command=self.root.destroy, bg=self.colors["panel"], fg=self.colors["fg"], activebackground=self.colors["panel"], activeforeground=self.colors["fg"], disabledforeground=self.colors["disabled_fg"], relief="flat", highlightbackground=self.colors["border"], highlightthickness=1, bd=0, padx=18, pady=8)  # Create the secondary Done button.
        self.done_button.pack(side="right")  # Pack the Done button just to the left of the Fix button.

    def _set_fix_button_enabled(self, enabled: bool) -> None:  # Define a helper that applies consistent enabled and disabled styling to the Fix button.
        self.fix_button.config(state="normal" if enabled else "disabled")  # Switch the widget state based on whether repair is allowed.
        self.fix_button.config(bg=self.colors["accent"] if enabled else self.colors["disabled_bg"])  # Change the button background so disabled state is visually obvious.
        self.fix_button.config(activebackground=self.colors["accent"] if enabled else self.colors["disabled_bg"])  # Keep the active background aligned with the current enabled state.

    def refresh_status(self) -> None:  # Define a helper that refreshes the displayed system state.
        privilege_text = f"Privilege level: {'Administrator' if self.is_admin else 'Standard user'}"  # Build the exact privilege-status line required by the specification.
        try:  # Start a protected block because registry reads can fail.
            headline_text, raw_value_text, fix_needed = get_wpbt_state()  # Read the current registry-based WPBT state.
            self.wpbt_status_label.config(text=headline_text, fg=self.colors["success"] if not fix_needed else self.colors["error"])  # Update the main headline in green for safe or red for vulnerable.
            self.privilege_status_label.config(text=privilege_text, fg=self.colors["fg"])  # Update the privilege-status line.
            self.registry_value_label.config(text=f"Registry value: {raw_value_text}", fg=self.colors["muted"])  # Update the raw registry-value line.
            if not fix_needed:  # Check whether the machine is already protected.
                self.instruction_label.config(text=INSTRUCTION_NOT_NEEDED, fg=self.colors["success"])  # Show the no-action-needed instruction.
                self._set_fix_button_enabled(False)  # Disable the Fix button because there is nothing to change.
                return  # Stop here because the safe state is fully handled.
            if self.is_admin:  # Check whether the process is elevated and can apply the fix.
                self.instruction_label.config(text=INSTRUCTION_FIX, fg=self.colors["fg"])  # Tell the elevated user exactly what to do.
                self._set_fix_button_enabled(True)  # Enable the Fix button for an elevated vulnerable machine.
                return  # Stop here because the vulnerable elevated state is fully handled.
            self.instruction_label.config(text=INSTRUCTION_ADMIN_REQUIRED, fg=self.colors["fg"])  # Explain why the fix button is unavailable for a standard user.
            self._set_fix_button_enabled(False)  # Keep the Fix button disabled until the program is rerun elevated.
        except Exception as exc:  # Catch any unexpected failure while reading status.
            self.wpbt_status_label.config(text=STATUS_UNKNOWN, fg=self.colors["error"])  # Show a clear status failure message.
            self.privilege_status_label.config(text=privilege_text, fg=self.colors["fg"])  # Still show the current privilege level.
            self.registry_value_label.config(text=f"Registry value: Error: {exc}", fg=self.colors["error"])  # Show the registry error detail.
            self.instruction_label.config(text=INSTRUCTION_ADMIN_REQUIRED if not self.is_admin else INSTRUCTION_STATUS_ERROR, fg=self.colors["error"])  # Show the appropriate instruction for the failure case.
            self._set_fix_button_enabled(False)  # Disable the Fix button because the status is unknown.

    def apply_fix(self) -> None:  # Define the handler that applies the registry fix.
        if not self.is_admin:  # Check whether the process is elevated before attempting a write.
            self.wpbt_status_label.config(text=STATUS_VULNERABLE, fg=self.colors["error"])  # Keep the vulnerable headline visible.
            self.instruction_label.config(text=INSTRUCTION_ADMIN_REQUIRED, fg=self.colors["error"])  # Explain why the write cannot proceed.
            self._set_fix_button_enabled(False)  # Keep the Fix button disabled because the write would fail.
            return  # Stop here because the registry write requires elevation.
        try:  # Start a protected block because the registry write can fail.
            write_disable_wpbt_value()  # Write DisableWpbtExecution = 1 into the registry.
            self.refresh_status()  # Refresh the UI so it reflects the new protected state.
        except Exception as exc:  # Catch any registry write failure.
            self.wpbt_status_label.config(text=STATUS_VULNERABLE, fg=self.colors["error"])  # Keep the vulnerable headline visible after a failed repair.
            self.instruction_label.config(text=f"Failed to apply the fix: {exc}", fg=self.colors["error"])  # Show the failure reason directly in the UI.
            self._set_fix_button_enabled(True)  # Leave the Fix button enabled so the user can try again.


def main() -> None:  # Define the application entry point.
    if not is_supported_windows_platform():  # Check whether the script is running on supported Windows.
        show_platform_error_and_exit()  # Show the required unsupported-platform error and exit immediately.
    if tk is None:  # Check whether tkinter is available before trying to create the GUI.
        print(f"{APP_TITLE} requires the Python tkinter package.")  # Explain the missing GUI dependency in a simple console message.
        raise SystemExit(1)  # Exit with a non-zero status because the application cannot open its window.
    root = tk.Tk()  # Create the tkinter root window.
    WpbtRepairApp(root)  # Build the application UI.
    root.mainloop()  # Enter the tkinter event loop.


if __name__ == "__main__":  # Check whether this file is being executed directly.
    main()  # Run the application.
