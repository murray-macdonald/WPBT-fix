# WPBT Vulnerability Repair Tool

Small open-source Windows (Python and Tkinter) utility that allows end users to check and apply registry-based WPBT mitigation.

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

A Windows build should be produced on a Windows machine, not from Linux/WSL. This repo includes:

- `wpbt_repair_tool.spec` for PyInstaller
- `build_windows.ps1` to install PyInstaller and build the `.exe`
- `sign_windows.ps1` to Authenticode-sign the built executable with `signtool.exe`

### Build on Windows

From PowerShell in the repo root:

```powershell
.\build_windows.ps1 -Clean
```

Output:

- `dist\WPBT Vulnerability Repair Tool.exe`

### Sign on Windows

If your certificate is installed in the Windows certificate store:

```powershell
.\sign_windows.ps1 -FilePath ".\dist\WPBT Vulnerability Repair Tool.exe" -CertificateThumbprint "<thumbprint>"
```

If you have a `.pfx` file:

```powershell
.\sign_windows.ps1 -FilePath ".\dist\WPBT Vulnerability Repair Tool.exe" -PfxPath "C:\path\to\certificate.pfx" -PfxPassword "<password>"
```

### Notes

- `signtool.exe` is typically installed with the Windows SDK.
- Timestamping is enabled by default so the signature remains valid after certificate expiry.
- The program uses only Python standard library modules, which keeps packaging straightforward.
