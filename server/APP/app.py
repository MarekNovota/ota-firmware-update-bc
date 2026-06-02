from flask import Flask, render_template, url_for, request, send_from_directory, redirect
from pathlib import Path
import hashlib
import json
import re
from datetime import datetime, timezone
import subprocess
import sys
import os

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
FIRMWARE_DIR = BASE_DIR / "firmware_store"
MANIFEST_PATH = FIRMWARE_DIR / "manifest.json"

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


def _allowed_firmware_filename(name: str) -> bool:
    return "." in name and name.rsplit(".", 1)[1].lower() == "bin"


def _allowed_json_filename(name: str) -> bool:
    return "." in name and name.rsplit(".", 1)[1].lower() == "json"


def _safe_filename(name: str) -> str:
    name = (name or "").strip().replace(" ", "_")
    name = re.sub(r"[^A-Za-z0-9._-]+", "", name)
    return name or "firmware.bin"


def _sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_manifest() -> dict:
    if not MANIFEST_PATH.exists():
        return {"device_model": "esp32", "latest": None, "releases": []}
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _save_manifest(data: dict) -> None:
    FIRMWARE_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")



def _find_release(manifest: dict, device_model: str, version: str):
    for r in manifest.get("releases", []):
        if r.get("device_model") == device_model and r.get("version") == version:
            return r
    return None


def _get_ota_target_release(manifest: dict):
    if manifest.get("ota_mode") != "pinned":
        return None

    ota_target = manifest.get("ota_target") or {}
    device_model = ota_target.get("device_model")
    version = ota_target.get("version")

    if not device_model or not version:
        return None

    return _find_release(manifest, device_model, version)


def _manifest_for_single_release(manifest: dict, release: dict) -> dict:
    return {
        "device_model": release.get("device_model"),
        "latest": release.get("version"),
        "ota_mode": "pinned",
        "ota_target": manifest.get("ota_target"),
        "releases": [release],
    }


def _parse_flasher_args(data: dict) -> dict:

    app_info = data.get("app") or {}
    partition_table_info = data.get("partition-table") or {}
    otadata_info = data.get("otadata") or {}
    extra = data.get("extra_esptool_args") or {}

    encrypted_raw = app_info.get("encrypted")
    app_encrypted = str(encrypted_raw).lower() == "true"

    chip = extra.get("chip")
    if not isinstance(chip, str) or not chip:
        chip = "esp32s3"

    app_offset = app_info.get("offset")
    if not isinstance(app_offset, str) or not app_offset:
        app_offset = None

    partition_table_offset = partition_table_info.get("offset")
    if not isinstance(partition_table_offset, str) or not partition_table_offset:
        partition_table_offset = "0x8000"

    otadata_offset = otadata_info.get("offset")
    if not isinstance(otadata_offset, str) or not otadata_offset:
        otadata_offset = None

    return {
        "app_encrypted": app_encrypted,
        "chip": chip,
        "app_offset": app_offset,
        "partition_table_offset": partition_table_offset,
        "otadata_offset": otadata_offset,
    }


def _idf_tools() -> tuple[Path, Path]:
    idf_path = os.environ.get("IDF_PATH")
    if not idf_path:
        raise RuntimeError("IDF_PATH nie je nastaveny. Nastav ho v PyCharm Run Configuration.")

    idf = Path(idf_path)
    parttool = idf / "components" / "partition_table" / "parttool.py"
    otatool = idf / "components" / "app_update" / "otatool.py"

    if not parttool.exists():
        raise RuntimeError(f"parttool.py sa nenasiel: {parttool}")
    if not otatool.exists():
        raise RuntimeError(f"otatool.py sa nenasiel: {otatool}")

    return parttool, otatool


def _run_cmd(cmd: list[str], timeout: int = 600) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(BASE_DIR),
            timeout=timeout,
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired:
        return False, "Prikaz timeout."
    except Exception as e:
        return False, f"Chyba pri spusteni: {e}"

    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    if result.returncode != 0:
        return False, output or "Prikaz zlyhal."
    return True, output or "OK"


def _read_active_slot(com_port: str):
    try:
        _, otatool = _idf_tools()
    except Exception:
        return None

    ok, out = _run_cmd(
        [
            sys.executable,
            str(otatool),
            "--port", com_port,
            "read_otadata",
        ],
        timeout=120
    )
    if not ok:
        return None

    text = out.lower()
    patterns = [
        r"slot\s*[:=]\s*(\d)",
        r"ota[_\s-]*slot\s*[:=]\s*(\d)",
        r"boot\s*partition.*ota_(\d)",
        r"ota_(\d)",
    ]
    for p in patterns:
        m = re.search(p, text)
        if m:
            v = int(m.group(1))
            if v in (0, 1):
                return v
    return None


def _choose_target_slot(com_port: str, form_slot: str) -> int:

    if form_slot in ("0", "1"):
        return int(form_slot)


    active = _read_active_slot(com_port)
    if active in (0, 1):
        return 1 - active


    return 1


def _flash_release_via_uart(selected: dict, com_port: str, target_slot: int) -> tuple[bool, str]:
    device_model = _safe_filename(selected.get("device_model", "esp32"))
    version = _safe_filename(selected.get("version", ""))
    filename = _safe_filename(selected.get("filename", "firmware.bin"))

    if target_slot not in (0, 1):
        return False, "Neplatny OTA slot (0 alebo 1)."

    firmware_path = FIRMWARE_DIR / device_model / version / filename
    if not firmware_path.exists():
        return False, f"Firmware subor neexistuje: {firmware_path}"

    try:
        _, otatool = _idf_tools()
    except Exception as e:
        return False, str(e)

    partition_table_offset = selected.get("partition_table_offset") or "0x10000"
    chip = selected.get("chip") or "esp32s3"


    ota_offsets = {
        "0": "0x20000",
        "1": "0x180000"
    }
    app_offset = ota_offsets.get(str(target_slot), "0x20000")


    ok, out_write = _run_cmd(
        [
            sys.executable,
            "-m", "esptool",
            "--chip", chip,
            "--port", com_port,
            "write_flash",
            "--flash_mode", "dio",
            "--flash_freq", "80m",
            "--flash_size", "keep",
            app_offset,
            str(firmware_path),
        ],
        timeout=600
    )
    if not ok:
        return False, f"esptool write_flash zlyhal:\n{out_write}"


    ok, out_switch = _run_cmd(
        [
            sys.executable,
            str(otatool),
            "--port", com_port,
            "--partition-table-offset", str(partition_table_offset),
            "switch_ota_partition",
            "--slot", str(target_slot),
        ],
        timeout=120
    )
    if not ok:
        return False, f"switch_ota_partition zlyhal:\n{out_switch}"

    return True, (
        f"OK: firmware zapisany do ota_{target_slot} na offsete {app_offset}.\n"
        f"Dalsi boot bude z ota_{target_slot}.\n\n"
        f"Partition table offset: {partition_table_offset}\n"
        f"Chip: {chip}\n\n"
        f"[WRITE OUTPUT]\n{out_write}\n\n"
        f"[SWITCH OUTPUT]\n{out_switch}"
    )

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/update")
def update():
    manifest = _load_manifest()
    releases = list(manifest.get("releases", []))
    releases.sort(key=lambda r: r.get("uploaded_at", ""), reverse=True)
    return render_template("update.html", releases=releases, selected=None)


@app.route("/update/<device_model>/<version>", methods=["GET", "POST"])
def update_release(device_model: str, version: str):
    manifest = _load_manifest()
    releases = list(manifest.get("releases", []))
    releases.sort(key=lambda r: r.get("uploaded_at", ""), reverse=True)

    selected = _find_release(manifest, device_model, version)
    if not selected:
        return "Firmware release not found", 404

    message = None
    error = None

    if request.method == "POST":
        com_port = (request.form.get("com_port") or "").strip()
        ota_slot_form = (request.form.get("ota_slot") or "").strip()

        if not com_port:
            error = "Vyber COM port."
        else:
            target_slot = _choose_target_slot(com_port, ota_slot_form)
            ok, output = _flash_release_via_uart(selected, com_port, target_slot)
            if ok:
                message = (
                    f"Firmware {selected.get('version')} bol uspesne nahraty na {com_port}, "
                    f"boot slot je ota_{target_slot}."
                )
            else:
                error = output

    return render_template(
        "update.html",
        releases=releases,
        selected=selected,
        message=message,
        error=error,
    )


@app.route("/firmware", methods=["GET", "POST"])
def firmware():
    message = None
    error = None

    if request.method == "POST":
        version = (request.form.get("version") or "").strip()
        device_model = (request.form.get("device_model") or "esp32").strip()

        firmware_file = request.files.get("firmware_file")
        flasher_args_file = request.files.get("flasher_args_file")

        if not version:
            error = "Zadaj verziu (napr. 1.2.3)."
        elif not firmware_file or not firmware_file.filename:
            error = "Vyber app firmware (.bin)."
        elif not _allowed_firmware_filename(firmware_file.filename):
            error = "App firmware musi byt .bin subor."
        elif not flasher_args_file or not flasher_args_file.filename:
            error = "Vyber flasher_args.json z ESP-IDF build/."
        elif not _allowed_json_filename(flasher_args_file.filename):
            error = "flasher_args_file musi byt .json subor."
        else:
            target_dir = FIRMWARE_DIR / _safe_filename(device_model) / _safe_filename(version)
            target_dir.mkdir(parents=True, exist_ok=True)

            fw_name = _safe_filename(firmware_file.filename)
            fw_path = target_dir / fw_name
            firmware_file.save(fw_path)

            flasher_name = "flasher_args.json"
            flasher_path = target_dir / flasher_name
            flasher_args_file.save(flasher_path)

            try:
                flasher_data = json.loads(flasher_path.read_text(encoding="utf-8"))
                app_encrypted, chip = _parse_flasher_args(flasher_data)
            except Exception as e:
                try:
                    flasher_data = json.loads(flasher_path.read_text(encoding="utf-8"))
                    flasher_meta = _parse_flasher_args(flasher_data)
                except Exception as e:
                    try:
                        fw_path.unlink(missing_ok=True)
                        flasher_path.unlink(missing_ok=True)
                    except Exception:
                        pass
                    error = f"Chybny flasher_args.json: {e}"
                else:
                    sha256 = _sha256_of_file(fw_path)
                    url = url_for(
                        "download_firmware",
                        device_model=device_model,
                        version=version,
                        filename=fw_name,
                        _external=True,
                    )
                    now = datetime.now(timezone.utc).isoformat()

                    manifest = _load_manifest()
                    releases = manifest.get("releases", [])
                    releases = [
                        r for r in releases
                        if not (r.get("device_model") == device_model and r.get("version") == version)
                    ]
                    releases.append(
                        {
                            "device_model": device_model,
                            "version": version,
                            "url": url,
                            "sha256": sha256,
                            "uploaded_at": now,
                            "filename": fw_name,
                            "app_encrypted": flasher_meta["app_encrypted"],
                            "chip": flasher_meta["chip"],
                            "app_offset": flasher_meta["app_offset"],
                            "partition_table_offset": flasher_meta["partition_table_offset"],
                            "otadata_offset": flasher_meta["otadata_offset"],
                            "flasher_args": flasher_name,
                        }
                    )
                    releases.sort(key=lambda r: r.get("uploaded_at", ""))

                manifest["releases"] = releases
                manifest["latest"] = version
                _save_manifest(manifest)

                message = f"Nahrane: {fw_name} (verzia {version}), sha256={sha256[:12]}..."

    manifest = _load_manifest()
    releases = list(manifest.get("releases", []))
    releases.sort(key=lambda r: r.get("uploaded_at", ""), reverse=True)

    return render_template(
        "firmware.html",
        message=message,
        error=error,
        releases=releases,
        latest=manifest.get("latest"),
    )
def _find_latest_release(manifest: dict, device_model: str | None = None):
    releases = list(manifest.get("releases", []))

    if device_model:
        releases = [
            r for r in releases
            if r.get("device_model") == device_model
        ]

    if not releases:
        return None

    releases.sort(key=lambda r: r.get("uploaded_at", ""), reverse=True)
    return releases[0]


def _ota_manifest_response(release: dict):
    return {
        "device_model": release.get("device_model"),
        "version": release.get("version"),
        "url": release.get("url"),
        "sha256": release.get("sha256"),
        "filename": release.get("filename"),
        "uploaded_at": release.get("uploaded_at"),
        "chip": release.get("chip"),
        "app_encrypted": release.get("app_encrypted", False),
    }


@app.route("/firmware/ota-target/<device_model>/<version>", methods=["POST"])
def set_ota_target(device_model: str, version: str):
    manifest = _load_manifest()

    device_model = _safe_filename(device_model)
    version = _safe_filename(version)

    selected = _find_release(manifest, device_model, version)
    if not selected:
        return "Firmware release not found", 404

    manifest["device_model"] = device_model
    manifest["latest"] = version
    manifest["ota_mode"] = "pinned"
    manifest["ota_target"] = {
        "device_model": device_model,
        "version": version,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    _save_manifest(manifest)

    return redirect(url_for("update_release", device_model=device_model, version=version))

@app.route("/firmware/ota-target/latest/<device_model>", methods=["POST"])
def clear_ota_target(device_model: str):
    manifest = _load_manifest()

    device_model = _safe_filename(device_model)

    manifest["device_model"] = device_model
    manifest["ota_mode"] = "latest"
    manifest["ota_target"] = None

    releases = [
        r for r in manifest.get("releases", [])
        if r.get("device_model") == device_model
    ]

    if releases:
        releases.sort(key=lambda r: r.get("uploaded_at", ""), reverse=True)
        manifest["latest"] = releases[0].get("version")
    else:
        manifest["latest"] = None

    _save_manifest(manifest)

    return redirect(url_for("update"))

@app.route("/firmware/manifest.json")
def firmware_manifest():
    manifest = _load_manifest()

    selected = _get_ota_target_release(manifest)
    if selected:
        response_manifest = _manifest_for_single_release(manifest, selected)
    else:
        response_manifest = manifest

    return app.response_class(
        response=json.dumps(response_manifest, ensure_ascii=False, indent=2),
        status=200,
        mimetype="application/json",
    )




@app.route("/firmware/manifest/<device_model>/<version>.json")
def firmware_manifest_release(device_model: str, version: str):
    manifest = _load_manifest()

    device_model = _safe_filename(device_model)
    version = _safe_filename(version)

    selected = _find_release(manifest, device_model, version)
    if not selected:
        return app.response_class(
            response=json.dumps(
                {
                    "error": "Firmware release not found",
                    "device_model": device_model,
                    "version": version,
                },
                ensure_ascii=False,
                indent=2,
            ),
            status=404,
            mimetype="application/json",
        )

    return app.response_class(
        response=json.dumps(selected, ensure_ascii=False, indent=2),
        status=200,
        mimetype="application/json",
    )


@app.route("/firmware/files/<device_model>/<version>/<path:filename>")
def download_firmware(device_model: str, version: str, filename: str):
    device_model = _safe_filename(device_model)
    version = _safe_filename(version)
    filename = _safe_filename(filename)

    directory = FIRMWARE_DIR / device_model / version
    path = directory / filename
    if not path.exists() or not path.is_file():
        return "Not found", 404

    return send_from_directory(directory, filename, as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)