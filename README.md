# WPBT Vulnerability Repair Tool

Small open-source Windows utility built with Python and Tkinter for checking and applying the registry-based WPBT mitigation.

## What it does

- Detects the current `DisableWpbtExecution` registry value.
- Shows whether the machine is vulnerable, already protected, or in an unknown/error state.
- Shows whether the current process is running as `Administrator` or `Standard user`.
- Enables `Fix` only when the machine is vulnerable and the process is elevated.
- Uses the current Windows app light/dark preference from `AppsUseLightTheme` when available.

## Registry mitigation

- Key: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`
- Value: `DisableWpbtExecution`
- Type: `REG_DWORD`
- Secure value: `1`

## Run from source

```bash
python wpbt_repair_tool.py
```

This utility is Windows-only. On non-Windows platforms it shows an error and exits.

## Packaging with PyInstaller

A typical single-file windowed build command is:

```bash
pyinstaller --onefile --windowed --name "WPBT Vulnerability Repair Tool" wpbt_repair_tool.py
```

The program uses only Python standard library modules, which keeps packaging straightforward.
