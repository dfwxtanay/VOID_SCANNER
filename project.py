from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS
from PIL import Image, ExifTags
import pillow_heif
import io, os, uuid, tempfile, subprocess, shutil, zipfile, json

pillow_heif.register_heif_opener()

app = Flask(__name__)
CORS(app)

# ── Config ──────────────────────────────────────────────────────────────────
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024   # 100 MB for batch/video

SAFE_FOLDER = "safe_images"
os.makedirs(SAFE_FOLDER, exist_ok=True)

TAGS = ExifTags.TAGS

ALLOWED_IMAGE_MIME = {
    "image/jpeg", "image/png", "image/webp",
    "image/heic", "image/heif", "image/jpg"
}
ALLOWED_VIDEO_MIME = {
    "video/mp4", "video/quicktime", "video/x-m4v"
}

EXIFTOOL_BIN = shutil.which("exiftool")
FFPROBE_BIN  = shutil.which("ffprobe")
FFMPEG_BIN   = shutil.which("ffmpeg")


# ── Helpers ──────────────────────────────────────────────────────────────────

def validate_image(file):
    """Return (image_bytes, error_string). error_string is None on success."""
    if not file:
        return None, "No image uploaded"
    if file.content_type not in ALLOWED_IMAGE_MIME:
        return None, f"Unsupported file type: {file.content_type}"
    data = file.read()
    if len(data) == 0:
        return None, "Uploaded file is empty"
    return data, None


def convert_to_degrees(val):
    """
    Convert GPS IFDRational / tuple values to decimal degrees.
    Works with both old-style (num, denom) tuples and modern IFDRational objects.
    """
    parts = [float(v) for v in val]
    return parts[0] + parts[1] / 60.0 + parts[2] / 3600.0


def strip_metadata_pillow(image: Image.Image) -> Image.Image:
    """Return a clean copy of *image* with all metadata removed (Pillow method)."""
    clean = Image.new(image.mode, image.size)
    clean.putdata(list(image.getdata()))
    return clean


def strip_metadata_exiftool(src_path: str, dst_path: str) -> bool:
    """
    Use exiftool to strip ALL metadata from src_path, saving to dst_path.
    Returns True on success, False if exiftool unavailable or error.
    """
    if not EXIFTOOL_BIN:
        return False
    try:
        result = subprocess.run(
            [EXIFTOOL_BIN, "-all=", "-tagsfromfile", "@", "-ColorSpaceTags",
             "-o", dst_path, src_path],
            capture_output=True, timeout=30
        )
        return result.returncode == 0 and os.path.isfile(dst_path)
    except Exception:
        return False


def strip_metadata_selective_exiftool(src_path: str, dst_path: str,
                                      strip_gps: bool, strip_device: bool,
                                      strip_timestamp: bool, strip_serial: bool) -> bool:
    """Selectively strip specific exif tag groups using exiftool."""
    if not EXIFTOOL_BIN:
        return False
    cmd = [EXIFTOOL_BIN]
    if strip_gps:
        cmd += ["-GPS*=", "-GPSInfo="]
    if strip_device:
        cmd += ["-Make=", "-Model=", "-LensModel=", "-LensMake="]
    if strip_timestamp:
        cmd += ["-DateTimeOriginal=", "-CreateDate=", "-ModifyDate=", "-DateTime="]
    if strip_serial:
        cmd += ["-BodySerialNumber=", "-SerialNumber=", "-CameraSerialNumber="]

    if len(cmd) == 1:
        # Nothing to strip — just copy
        shutil.copy2(src_path, dst_path)
        return True

    cmd += ["-o", dst_path, src_path]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        return result.returncode == 0 and os.path.isfile(dst_path)
    except Exception:
        return False


def analyze_exif(image: Image.Image):
    """
    Extract EXIF from a Pillow image.
    Returns dict with: unsafe, safe, risk_score, risk_level, risk_reasons,
    recommendations, latitude, longitude.
    """
    exif_data = image.getexif()
    unsafe = {}
    safe = {}
    risk_score = 0
    risk_reasons = []
    latitude = None
    longitude = None

    if exif_data:
        for tag_id, value in exif_data.items():
            tag = TAGS.get(tag_id, str(tag_id))

            if tag == "GPSInfo":
                # Pillow might return just an integer offset for GPSInfo. Fetch the actual IFD.
                if not isinstance(value, dict):
                    if hasattr(exif_data, 'get_ifd'):
                        value = exif_data.get_ifd(0x8825)
                    else:
                        value = {}
                gps_info = value
                if isinstance(gps_info, dict) and 2 in gps_info and 4 in gps_info:
                    try:
                        lat = convert_to_degrees(gps_info[2])
                        lon = convert_to_degrees(gps_info[4])
                        if gps_info.get(1, "N") != "N":
                            lat = -lat
                        if gps_info.get(3, "E") != "E":
                            lon = -lon
                        latitude = lat
                        longitude = lon
                        risk_score += 50
                        risk_reasons.append("GPS location data detected (+50)")
                        unsafe["GPSLatitude"]  = str(round(lat, 6))
                        unsafe["GPSLongitude"] = str(round(lon, 6))
                    except Exception:
                        safe["GPSInfo"] = "Present but unreadable"

            elif tag in ("Make", "Model"):
                risk_score += 10
                risk_reasons.append(f"Device info exposed: {tag} (+10)")
                unsafe[tag] = str(value)

            elif tag == "DateTimeOriginal":
                risk_score += 15
                risk_reasons.append("Original capture time exposed (+15)")
                unsafe[tag] = str(value)

            elif tag == "BodySerialNumber":
                risk_score += 25
                risk_reasons.append("Camera serial number exposed (+25)")
                unsafe[tag] = str(value)

            else:
                safe[str(tag)] = str(value)

    risk_score = min(risk_score, 100)

    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    recommendations = []
    if risk_score >= 80:
        recommendations.append("This image is highly sensitive. Avoid sharing publicly.")
    if latitude is not None:
        recommendations.append("Remove GPS location before posting online.")
    if "Make" in unsafe or "Model" in unsafe:
        recommendations.append("Device information can enable fingerprint tracking.")
    if "DateTimeOriginal" in unsafe:
        recommendations.append("Timestamp reveals when the photo was taken.")
    if "BodySerialNumber" in unsafe:
        recommendations.append("Camera serial number can uniquely identify your device.")
    if not recommendations:
        recommendations.append("No major privacy risks detected.")

    return {
        "unsafe": unsafe,
        "safe": safe,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": risk_reasons,
        "recommendations": recommendations,
        "latitude": latitude,
        "longitude": longitude,
    }


def analyze_video_ffprobe(filepath: str) -> dict:
    """
    Extract metadata from a video file using ffprobe.
    Returns a structured dict with unsafe/safe metadata, risk score etc.
    """
    if not FFPROBE_BIN:
        return {"error": "ffprobe not available on this server"}

    try:
        cmd = [
            FFPROBE_BIN, "-v", "quiet", "-print_format", "json",
            "-show_format", "-show_streams", filepath
        ]
        result = subprocess.run(cmd, capture_output=True, timeout=30, text=True)
        if result.returncode != 0:
            return {"error": "ffprobe failed to read file"}

        probe = json.loads(result.stdout)
    except Exception as e:
        return {"error": str(e)}

    fmt_tags  = probe.get("format", {}).get("tags", {})
    unsafe    = {}
    safe      = {}
    risk_score = 0
    risk_reasons = []

    def check_tag(key, display, score, reason):
        val = fmt_tags.get(key) or fmt_tags.get(key.lower()) or fmt_tags.get(key.upper())
        if val:
            unsafe[display] = str(val)
            risk_reasons.append(reason)
            return score
        return 0

    risk_score += check_tag("location",            "GPS_Location",      50, "GPS location tag detected (+50)")
    risk_score += check_tag("com.apple.quicktime.location.ISO6709", "GPS_Location_Apple", 50, "Apple GPS location detected (+50)")
    risk_score += check_tag("make",                "Camera_Make",       10, "Camera make exposed (+10)")
    risk_score += check_tag("model",               "Camera_Model",      10, "Camera model exposed (+10)")
    risk_score += check_tag("creation_time",       "Creation_Time",     15, "Capture timestamp exposed (+15)")
    risk_score += check_tag("encoder",             "Encoder_Software",  10, "Encoder software fingerprint (+10)")
    risk_score += check_tag("com.apple.quicktime.software", "iOS_Software",  10, "iOS software version exposed (+10)")
    risk_score += check_tag("com.apple.quicktime.creationdate", "Apple_CreationDate", 15, "Apple creation date exposed (+15)")

    # All remaining tags go to safe
    known_unsafe_keys = {"location", "make", "model", "creation_time", "encoder",
                         "com.apple.quicktime.location.iso6709",
                         "com.apple.quicktime.software",
                         "com.apple.quicktime.creationdate"}
    for k, v in fmt_tags.items():
        if k.lower() not in known_unsafe_keys:
            safe[k] = str(v)

    # Add stream info to safe
    for i, stream in enumerate(probe.get("streams", [])):
        codec = stream.get("codec_name", "unknown")
        ctype = stream.get("codec_type", "unknown")
        safe[f"Stream_{i}_{ctype}"] = codec

    risk_score = min(risk_score, 100)

    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    recommendations = []
    if "GPS_Location" in unsafe or "GPS_Location_Apple" in unsafe:
        recommendations.append("Remove GPS metadata before sharing this video.")
    if "Camera_Make" in unsafe or "Camera_Model" in unsafe:
        recommendations.append("Device make/model can be used to fingerprint you.")
    if "Creation_Time" in unsafe or "Apple_CreationDate" in unsafe:
        recommendations.append("Creation timestamp reveals when video was recorded.")
    if "iOS_Software" in unsafe:
        recommendations.append("iOS version reveals device software, a security risk.")
    if not recommendations:
        recommendations.append("No major privacy risks detected in this video.")

    return {
        "unsafe": unsafe,
        "safe": safe,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": risk_reasons,
        "recommendations": recommendations,
        "latitude": None,
        "longitude": None,
    }


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    data, err = validate_image(request.files.get("image"))
    if err:
        return jsonify({"error": err}), 400
    try:
        image = Image.open(io.BytesIO(data))
    except Exception as e:
        return jsonify({"error": f"Cannot open image: {e}"}), 400

    result = analyze_exif(image)
    result["exiftool_available"] = bool(EXIFTOOL_BIN)
    return jsonify(result)


@app.route("/clean", methods=["POST"])
def clean_metadata():
    """
    Strip metadata from an image. Supports selective stripping via query params:
    strip_gps, strip_device, strip_timestamp, strip_serial (all default True for full strip)
    Use selective=true query param to enable selective mode.
    """
    data, err = validate_image(request.files.get("image"))
    if err:
        return jsonify({"error": err}), 400

    try:
        image = Image.open(io.BytesIO(data))
    except Exception as e:
        return jsonify({"error": f"Cannot open image: {e}"}), 400

    selective     = request.args.get("selective", "false").lower() == "true"
    strip_gps     = request.args.get("strip_gps",       "true").lower() == "true"
    strip_device  = request.args.get("strip_device",    "true").lower() == "true"
    strip_ts      = request.args.get("strip_timestamp", "true").lower() == "true"
    strip_serial  = request.args.get("strip_serial",    "true").lower() == "true"

    filename = f"{uuid.uuid4()}_clean.png"
    path     = os.path.join(SAFE_FOLDER, filename)

    if selective and EXIFTOOL_BIN:
        # Save original to temp, then selective-strip to output
        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            success = strip_metadata_selective_exiftool(
                tmp_path, path, strip_gps, strip_device, strip_ts, strip_serial
            )
        finally:
            os.unlink(tmp_path)

        if not success:
            clean = strip_metadata_pillow(image)
            clean.save(path)
            method = "pillow_fallback"
        else:
            method = "exiftool_selective"

    elif EXIFTOOL_BIN and not selective:
        # Full strip via exiftool (most thorough)
        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            success = strip_metadata_exiftool(tmp_path, path)
        finally:
            os.unlink(tmp_path)

        if not success:
            clean = strip_metadata_pillow(image)
            clean.save(path)
            method = "pillow_fallback"
        else:
            method = "exiftool_full"
    else:
        clean = strip_metadata_pillow(image)
        clean.save(path)
        method = "pillow"

    tags_stripped = []
    if strip_gps:       tags_stripped.append("GPS Data")
    if strip_device:    tags_stripped.append("Device Info")
    if strip_ts:        tags_stripped.append("Timestamps")
    if strip_serial:    tags_stripped.append("Serial Numbers")
    if not selective:   tags_stripped = ["All Metadata"]

    return jsonify({
        "message": "Metadata stripped successfully. Your image is now safe to share.",
        "file": filename,
        "method": method,
        "tags_stripped": tags_stripped,
    })


@app.route("/generate", methods=["POST"])
def generate_report():
    """Analyze AND clean in one step. Returns analysis + download link."""
    data, err = validate_image(request.files.get("image"))
    if err:
        return jsonify({"error": err}), 400

    try:
        image = Image.open(io.BytesIO(data))
    except Exception as e:
        return jsonify({"error": f"Cannot open image: {e}"}), 400

    result = analyze_exif(image)

    # Strip and save
    filename = f"{uuid.uuid4()}_safe.png"
    path     = os.path.join(SAFE_FOLDER, filename)

    if EXIFTOOL_BIN:
        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            success = strip_metadata_exiftool(tmp_path, path)
        finally:
            os.unlink(tmp_path)
        if not success:
            clean = strip_metadata_pillow(image)
            clean.save(path)
    else:
        clean = strip_metadata_pillow(image)
        clean.save(path)

    return jsonify({
        "message": (
            f"Report generated. Found {len(result['unsafe'])} unsafe tag(s). "
            "Clean image is ready to download."
        ),
        "risk_score":  result["risk_score"],
        "risk_level":  result["risk_level"],
        "unsafe":      result["unsafe"],
        "safe":        result["safe"],
        "reasons":     result["reasons"],
        "recommendations": result["recommendations"],
        "unsafe_tags": list(result["unsafe"].keys()),
        "latitude":    result["latitude"],
        "longitude":   result["longitude"],
        "file":        filename,
        "exiftool_available": bool(EXIFTOOL_BIN),
    })


@app.route("/batch", methods=["POST"])
def batch_process():
    """
    Process multiple images at once.
    Returns per-file analysis + a zip archive of all cleaned images.
    """
    files = request.files.getlist("files[]")
    if not files or len(files) == 0:
        return jsonify({"error": "No files uploaded"}), 400
    if len(files) > 20:
        return jsonify({"error": "Maximum 20 files per batch"}), 400

    results       = []
    cleaned_paths = []
    zip_id        = str(uuid.uuid4())
    zip_dir       = os.path.join(SAFE_FOLDER, zip_id)
    os.makedirs(zip_dir, exist_ok=True)

    for f in files:
        if not f or f.content_type not in ALLOWED_IMAGE_MIME:
            results.append({
                "filename":   f.filename if f else "unknown",
                "error":      f"Unsupported type: {f.content_type if f else 'none'}",
                "risk_score": 0,
                "risk_level": "UNKNOWN",
            })
            continue

        raw = f.read()
        if len(raw) == 0:
            results.append({
                "filename": f.filename,
                "error": "Empty file",
                "risk_score": 0,
                "risk_level": "UNKNOWN",
            })
            continue

        try:
            image    = Image.open(io.BytesIO(raw))
            analysis = analyze_exif(image)
        except Exception as e:
            results.append({
                "filename":   f.filename,
                "error":      str(e),
                "risk_score": 0,
                "risk_level": "UNKNOWN",
            })
            continue

        # Strip and save clean copy
        clean_name = f"{uuid.uuid4()}_{os.path.basename(f.filename)}.png"
        clean_path = os.path.join(zip_dir, clean_name)

        if EXIFTOOL_BIN:
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                tmp.write(raw)
                tmp_path = tmp.name
            try:
                ok = strip_metadata_exiftool(tmp_path, clean_path)
            finally:
                os.unlink(tmp_path)
            if not ok:
                img_clean = strip_metadata_pillow(image)
                img_clean.save(clean_path)
        else:
            img_clean = strip_metadata_pillow(image)
            img_clean.save(clean_path)

        cleaned_paths.append(clean_path)
        results.append({
            "filename":        f.filename,
            "risk_score":      analysis["risk_score"],
            "risk_level":      analysis["risk_level"],
            "unsafe":          analysis["unsafe"],
            "safe":            analysis["safe"],
            "reasons":         analysis["reasons"],
            "recommendations": analysis["recommendations"],
            "latitude":        analysis["latitude"],
            "longitude":       analysis["longitude"],
            "clean_file":      clean_name,
            "error":           None,
        })

    # Create ZIP archive
    zip_filename = f"{zip_id}_batch_clean.zip"
    zip_path     = os.path.join(SAFE_FOLDER, zip_filename)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fp in cleaned_paths:
            zf.write(fp, os.path.basename(fp))

    # Clean up individual files in the temp zip dir (ZIP has them)
    shutil.rmtree(zip_dir, ignore_errors=True)

    return jsonify({
        "results":      results,
        "zip_file":     zip_filename,
        "total":        len(files),
        "processed":    len([r for r in results if not r.get("error")]),
        "errors":       len([r for r in results if r.get("error")]),
    })


@app.route("/analyze_video", methods=["POST"])
def analyze_video():
    """Analyze metadata from an uploaded video file using ffprobe."""
    f = request.files.get("video")
    if not f:
        return jsonify({"error": "No video file uploaded"}), 400

    # Allow broad set of video types (some browsers report different MIME)
    ctype = f.content_type or ""
    if not (ctype.startswith("video/") or ctype == "application/octet-stream"):
        return jsonify({"error": f"Unsupported type: {ctype}. Use MP4 or MOV."}), 400

    if not FFPROBE_BIN:
        return jsonify({"error": "ffprobe is not installed on this server."}), 500

    raw = f.read()
    if len(raw) == 0:
        return jsonify({"error": "Uploaded video is empty"}), 400

    ext = os.path.splitext(f.filename)[1] or ".mp4"
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(raw)
        tmp_path = tmp.name

    try:
        result = analyze_video_ffprobe(tmp_path)
    finally:
        os.unlink(tmp_path)

    if "error" in result:
        return jsonify(result), 500

    return jsonify(result)


@app.route("/clean_video", methods=["POST"])
def clean_video():
    """Strip metadata from a video file using ffmpeg and return a downloadable clean copy."""
    f = request.files.get("video")
    if not f:
        return jsonify({"error": "No video file uploaded"}), 400

    ctype = f.content_type or ""
    if not (ctype.startswith("video/") or ctype == "application/octet-stream"):
        return jsonify({"error": f"Unsupported type: {ctype}"}), 400

    if not FFMPEG_BIN:
        return jsonify({"error": "ffmpeg is not installed on this server."}), 500

    raw = f.read()
    if len(raw) == 0:
        return jsonify({"error": "Uploaded video is empty"}), 400

    ext = os.path.splitext(f.filename)[1] or ".mp4"
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(raw)
        tmp_path = tmp.name

    out_filename = f"{uuid.uuid4()}_clean.mp4"
    out_path     = os.path.join(SAFE_FOLDER, out_filename)

    try:
        # -map_metadata -1 strips all metadata; -c copy preserves quality
        result = subprocess.run(
            [FFMPEG_BIN, "-y", "-i", tmp_path,
             "-map_metadata", "-1",
             "-c:v", "copy", "-c:a", "copy",
             out_path],
            capture_output=True, timeout=120
        )
        if result.returncode != 0:
            return jsonify({"error": "ffmpeg failed to process video"}), 500
    finally:
        os.unlink(tmp_path)

    return jsonify({
        "message": "All video metadata stripped. Your video is now safe to share.",
        "file":    out_filename,
        "method":  "ffmpeg",
    })


@app.route("/download/<filename>")
def download(filename):
    safe_name = os.path.basename(filename)
    full_path = os.path.join(SAFE_FOLDER, safe_name)
    if not os.path.isfile(full_path):
        return jsonify({"error": "File not found"}), 404
    return send_file(full_path, as_attachment=True)


@app.route("/download_zip/<filename>")
def download_zip(filename):
    safe_name = os.path.basename(filename)
    full_path = os.path.join(SAFE_FOLDER, safe_name)
    if not os.path.isfile(full_path):
        return jsonify({"error": "ZIP not found"}), 404
    return send_file(full_path, as_attachment=True, mimetype="application/zip")


# ── Error handlers ────────────────────────────────────────────────────────────

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "File too large. Maximum size is 100 MB."}), 413


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001)