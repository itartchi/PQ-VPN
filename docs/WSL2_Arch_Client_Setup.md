# Guide: Setting Up WSL2 Arch Linux for PQC-VPN Client

This guide will walk you through setting up a Windows 11 machine to run the **PQ-VPN** client using WSL2 and Arch Linux.

## Phase 1: Install WSL2 on Windows 11

1.  Open **PowerShell** or **Command Prompt** as Administrator.
2.  Run the following command to enable WSL:
    ```powershell
    wsl --install --no-distribution
    ```
3.  **Restart your computer** when prompted.

## Phase 2: Install Arch Linux (ArchWSL)

Since Arch Linux is not available in the Microsoft Store, we use the **ArchWSL** project.

1.  Download the latest `Arch.zip` from the [ArchWSL Releases page](https://github.com/yuk7/ArchWSL/releases).
2.  Extract the zip file to a folder where you want to keep your Arch Linux installation (e.g., `C:\WSL\Arch`).
3.  Run `Arch.exe` in that folder to initialize the distribution.
4.  Once initialized, set WSL2 as the default version in PowerShell:
    ```powershell
    wsl --set-version Arch 2
    wsl --set-default Arch
    ```

## Phase 3: Initial Arch Setup (Inside WSL)

Open the Arch terminal and perform these steps:

1.  **Set the root password**:
    ```bash
    passwd
    ```
2.  **Create your user**:
    ```bash
    useradd -m -G wheel -s /bin/bash <your_username>
    passwd <your_username>
    ```
3.  **Configure Sudo**:
    ```bash
    EDITOR=nano visudo
    ```
    Uncomment the line: `%wheel ALL=(ALL) ALL` (remove the `#`).
4.  **Set default user** (Run this in PowerShell):
    ```powershell
    Arch.exe config --default-user <your_username>
    ```

## Phase 4: Install Dependencies

Inside your Arch WSL terminal, install the required tools:

```bash
sudo pacman -Syu --noconfirm
sudo pacman -S --noconfirm go git iproute2 wireguard-tools base-devel
```

## Phase 5: Enable TUN Capability

WireGuard requires a TUN device. WSL2 sometimes restricts this.

1.  **Test TUN support**:
    ```bash
    sudo ip tuntap add dev tun-test mode tun && echo "TUN OK" && sudo ip tuntap del dev tun-test mode tun
    ```
2.  If it fails with "Operation not permitted", do the following on **Windows**:
    *   Navigate to `%USERPROFILE%` (e.g., `C:\Users\YourName`).
    *   Create or edit a file named `.wslconfig`.
    *   Add these lines:
        ```ini
        [wsl2]
        kernelCommandLine = net.ifnames=0
        ```
    *   Restart WSL in PowerShell: `wsl --shutdown`.

## Phase 6: Run the PQ-VPN Client

1.  **Clone the repository**:
    ```bash
    git clone <repository_url>
    cd PQ-VPN
    ```
2.  **Find your WSL2 IP** (you will need to give this to the server if roaming is disabled):
    ```bash
    ip addr show eth0 | grep inet
    ```
3.  **Run the setup script**:
    You will need the Server's IP and its PQC public keys from the server's `setup_server.sh` output.
    ```bash
    SERVER_IP=<ARCH_SERVER_IP> \
    SERVER_KYBER_PUB=<SERVER_PUB_HEX> \
    SERVER_DILITHIUM_PUB=<SERVER_DIL_HEX> \
    ./demo/setup_client_wsl.sh
    ```

## Phase 7: Verification

1.  Check that `tun-pqc` interface exists: `ip addr show tun-pqc`.
2.  Ping the server: `ping 10.100.0.1`.
3.  Check logs for the `[PQC] Handshake complete` message in the background `pqc-vpn` process.

---
**Note:** Since WSL2 is behind a NAT, the server cannot initiate a connection to the client easily. Always ensure the client initiates the handshake first by sending a ping or traffic to the server's tunnel IP (`10.100.0.1`).
