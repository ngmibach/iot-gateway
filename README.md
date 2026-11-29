# IoT Gateway Monitor

Desktop app to monitor IoT gateways, register sensors, and watch metrics.

Works on **Windows** and **Linux**. No Docker and no WSL required.

---

## Installation guide

There are **three ways** to install the app:

1. [Download from GitHub Releases](#way-1--github-releases-recommended)
2. [Run the package from this repository](#way-2--from-the-repository-folder)
3. [Build it yourself](#way-3--build-it-yourself)

---

### Way 1 — GitHub Releases (recommended)

#### Step 1 — Open Releases

Go to [github.com/ngmibach/iot-gateway](https://github.com/ngmibach/iot-gateway).

On the right side, click **Tags**.

![Open Releases](assets/install-01-releases.png)

#### Step 2 — Open desktop-latest

Click **desktop-latest**.

![Open desktop-latest](assets/install-02-desktop-latest.png)

#### Step 3 — Show the files

Click **Assets** to expand the download list.

![Expand Assets](assets/install-03-assets.png)

#### Step 4 — Download the package

| Your system | File to download |
|-------------|------------------|
| **Windows** | `IoTGatewayMonitor.exe` |
| **Linux** | `IoTGatewayMonitor-x86_64.AppImage` |

![Download the package](assets/install-04-download.png)

#### Run it

- **Windows:** Right click `IoTGatewayMonitor.exe` and `Run as administrator` to run the app.
- **Linux:**
  ```bash
  chmod +x IoTGatewayMonitor-x86_64.AppImage
  ./IoTGatewayMonitor-x86_64.AppImage
  ```

> **Windows tip:** If Windows or the browser blocks the file, choose **Keep** / **More info → Run anyway**.

Direct link: [desktop-latest release](https://github.com/ngmibach/iot-gateway/releases/tag/desktop-latest)

---

### Way 2 — From the repository folder

A ready-made Windows package is already in this repo:

`apps/desktop/installation/IoTGatewayMonitor_IDS.exe`

1. Open the repository on your computer.
2. Go to the folder **`apps/desktop/installation/`**.
3. Right click **`IoTGatewayMonitor_IDS.exe`** and choose `Run as administrator` to run the app.

![Package inside the repository](assets/install-05-run.png)

---

### Way 3 — Build it yourself

Use this if you want to create a fresh package from source.

**Windows** (Git Bash or similar):

```bash
./apps/desktop/packaging/build_windows.sh
```

Output: `apps/desktop/dist/IoTGatewayMonitor.exe`

**Linux:**

```bash
./apps/desktop/packaging/build_linux_appimage.sh
```

Output: `apps/desktop/dist/IoTGatewayMonitor-x86_64.AppImage`

Then run the file the same way as in Way 1.

---

### First launch

1. Choose **Install monitoring** (downloads Loki, Prometheus, and Grafana once).
2. Click **Open app**.
3. Go to **Gateways → Registration** to find and install a gateway over SSH.

---

## Repository layout

| Path | Purpose |
|------|---------|
| `apps/desktop/` | Desktop UI and packaging |
| `apps/desktop/installation/` | Prebuilt package you can run directly |
| `apps/control-service/` | Control plane and provisioner |
| `gateway/agent/` | Gateway agent service |
| `gateway/ids/` | Gateway IDS |
| `assets/` | Screenshots for this guide |
