# Development setup

These steps are written for Windows 11 on arm64 (for example, a Snapdragon laptop). They also work on x86 Windows, and on Linux or macOS from step 3 onward.

## 1. WSL2 with Ubuntu

In an administrator PowerShell window:

```powershell
wsl --install -d Ubuntu-24.04
```

Restart if asked, then open Ubuntu and create your user. Keep the repo inside the Linux filesystem (`~/code/vigil`), not under `/mnt/c`, because builds are much faster there.

## 2. Docker

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/), which has a native Windows on Arm build and is free for personal use. In its settings, enable **Use the WSL 2 based engine** and turn on integration for your Ubuntu distro.

Alternatively, install Docker Engine directly inside Ubuntu (`sudo apt install docker.io docker-compose-v2`) and skip Docker Desktop.

## 3. Go and tools (inside Ubuntu)

```bash
sudo apt update && sudo apt install -y make git
# Go: get the linux-arm64 tarball (1.24 or newer) from https://go.dev/dl/
wget https://go.dev/dl/go1.24.7.linux-arm64.tar.gz
sudo tar -C /usr/local -xzf go1.24.7.linux-arm64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
```

## 4. Clone and run

```bash
git clone https://github.com/tylers3666/vigil.git ~/code/vigil
cd ~/code/vigil
make test lint
make up
curl localhost:8080/healthz
```

## 5. Windows-side testing (phase 2)

The agent's Windows Event Log input has to run on Windows itself. `make cross` builds `dist/vigil-agent-windows-arm64.exe`, which you can run from PowerShell. To get rich process and network events, install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), which supports arm64, with a community config such as SwiftOnSecurity's.

## Editor

VS Code with the **WSL** and **Go** extensions works well: run `code .` from inside the repo in Ubuntu.
