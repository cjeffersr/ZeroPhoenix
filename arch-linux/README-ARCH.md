# ZeroPhoenix for Arch Linux

Native Arch Linux build of **ZeroPhoenix** featuring the C++23 engine (`zerophoenix`), Arch Linux Command Deck (`zerophoenix-ui`), 1,378+ actions (1,370 shared catalog + 8 Arch-native `pacman`/`systemd`/`journalctl`/`lsusb`/`ss`/`lsblk` diagnostics), 50 timeout-hardened combos, structured JSON/KV + Diff views, and non-root USB `udev` rules for iOS and Android.

## Option 1: Install via Arch `makepkg` (Recommended)

```bash
cd arch-linux
makepkg -si
```

## Option 2: Direct Installer Script

```bash
bash arch-linux/install_arch.sh
```

## Option 3: CMake Build

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Usage

```bash
zerophoenix-ui                    # Launch interactive Arch Command Deck
zerophoenix-ui --summary          # Show action & combo inventory
zerophoenix-ui --run arch.usb_devices
zerophoenix-ui --combo combo.android_quick_id
zerophoenix --unrestricted        # Launch C++23 REPL directly
```

### Optional: iOS 17+ CoreDevice / RSD Support (`pymobiledevice3`)

```bash
python3 -m venv ~/.zpx-venv
~/.zpx-venv/bin/pip install -U pymobiledevice3
export PATH="$HOME/.zpx-venv/bin:$PATH"
```
