package com.blooddesk.app;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CameraMetadata;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Built-in zero-external-app native Android Camera2 + stripped ZXing QR-only scanner.
 * Decodes directly from YUV_420_888 luma plane at ~15-20 fps with crimson corner reticle & torch toggle.
 */
public final class QrScanActivity extends Activity implements TextureView.SurfaceTextureListener {
    private static final int COL_BG = Color.rgb(9, 10, 14);
    private static final int COL_CRIMSON = Color.rgb(217, 20, 58);

    private TextureView previewView;
    private Button torchBtn;
    private HandlerThread camThread;
    private Handler camHandler;

    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private CaptureRequest.Builder previewReq;
    private ImageReader imageReader;
    private String cameraId;
    private Size previewSize = new Size(1280, 720);
    private int sensorOrientation = 90;
    private boolean hasFlash = false;
    private boolean torchOn = false;
    private volatile boolean cameraClosing = false;

    private final QRCodeReader qrReader = new QRCodeReader();
    private final Map<DecodeHintType, Object> qrHints = new EnumMap<>(DecodeHintType.class);
    private final AtomicBoolean foundResult = new AtomicBoolean(false);
    private byte[] yScratch;
    private long lastDecodeMs = 0L;

    private final class ReticleOverlay extends View {
        private final Paint scrim = new Paint();
        private final Paint corner = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF box = new RectF();

        ReticleOverlay(Context ctx) {
            super(ctx);
            scrim.setColor(Color.argb(158, 9, 10, 14));
            border.setStyle(Paint.Style.STROKE);
            border.setStrokeWidth(dp(1));
            border.setColor(Color.argb(48, 255, 255, 255));
            corner.setStyle(Paint.Style.STROKE);
            corner.setStrokeWidth(dp(3));
            corner.setStrokeCap(Paint.Cap.ROUND);
            corner.setColor(COL_CRIMSON);
        }

        @Override
        protected void onDraw(Canvas c) {
            int w = getWidth(), h = getHeight();
            int sz = Math.min((int) (w * 0.72f), dp(272));
            float left = (w - sz) * 0.5f;
            float top = (h - sz) * 0.44f;
            box.set(left, top, left + sz, top + sz);

            // Dim outside the scan square
            c.drawRect(0, 0, w, box.top, scrim);
            c.drawRect(0, box.bottom, w, h, scrim);
            c.drawRect(0, box.top, box.left, box.bottom, scrim);
            c.drawRect(box.right, box.top, w, box.bottom, scrim);
            c.drawRect(box, border);

            float arm = dp(26);
            // Top-left
            c.drawLine(box.left, box.top, box.left + arm, box.top, corner);
            c.drawLine(box.left, box.top, box.left, box.top + arm, corner);
            // Top-right
            c.drawLine(box.right, box.top, box.right - arm, box.top, corner);
            c.drawLine(box.right, box.top, box.right, box.top + arm, corner);
            // Bottom-left
            c.drawLine(box.left, box.bottom, box.left + arm, box.bottom, corner);
            c.drawLine(box.left, box.bottom, box.left, box.bottom - arm, corner);
            // Bottom-right
            c.drawLine(box.right, box.bottom, box.right - arm, box.bottom, corner);
            c.drawLine(box.right, box.bottom, box.right, box.bottom - arm, corner);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        w.setStatusBarColor(COL_BG);
        w.setNavigationBarColor(COL_BG);

        qrHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        qrHints.put(DecodeHintType.CHARACTER_SET, "UTF-8");

        if (Build.VERSION.SDK_INT >= 23
                && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            Toast.makeText(this, I18n.t("Activa el permiso de cámara", "Grant camera permission"), Toast.LENGTH_SHORT).show();
            finish();
            return;
        }

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COL_BG);

        previewView = new TextureView(this);
        previewView.setSurfaceTextureListener(this);
        root.addView(previewView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        root.addView(new ReticleOverlay(this), new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        // Top controls: Back + Torch
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setPadding(dp(16), dp(36), dp(16), dp(12));

        Button backBtn = makePillBtn(I18n.t("Volver", "Back"), v -> finish());
        topBar.addView(backBtn);

        View spacer = new View(this);
        topBar.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));

        torchBtn = makePillBtn(I18n.t("Linterna", "Torch"), v -> toggleTorch());
        torchBtn.setVisibility(View.GONE);
        topBar.addView(torchBtn);

        root.addView(topBar, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP));

        // Bottom quiet prompt
        TextView hint = new TextView(this);
        hint.setText(I18n.t("Enfoca el código QR de BloodDesk en tu PC", "Point at the BloodDesk QR on your PC"));
        hint.setTextColor(Color.rgb(235, 237, 242));
        hint.setTypeface(Typeface.SANS_SERIF, Typeface.NORMAL);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        hint.setGravity(Gravity.CENTER);
        hint.setPadding(dp(24), dp(14), dp(24), dp(42));
        root.addView(hint, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));

        setContentView(root);
    }

    @Override
    protected void onResume() {
        super.onResume();
        startCameraThread();
        if (previewView != null && previewView.isAvailable()) {
            openCamera(previewView.getWidth(), previewView.getHeight());
        }
    }

    @Override
    protected void onPause() {
        closeCamera();
        stopCameraThread();
        super.onPause();
    }

    private void startCameraThread() {
        camThread = new HandlerThread("blooddesk-qr-cam");
        camThread.start();
        camHandler = new Handler(camThread.getLooper());
    }

    private void stopCameraThread() {
        if (camThread != null) {
            camThread.quitSafely();
            try { camThread.join(250L); } catch (InterruptedException ignored) {}
            camThread = null;
            camHandler = null;
        }
    }

    @Override
    public void onSurfaceTextureAvailable(SurfaceTexture st, int width, int height) {
        openCamera(width, height);
    }

    @Override
    public void onSurfaceTextureSizeChanged(SurfaceTexture st, int width, int height) {
        configurePreviewTransform(width, height);
    }

    @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture st) { closeCamera(); return true; }
    @Override public void onSurfaceTextureUpdated(SurfaceTexture st) {}

    private void openCamera(int viewW, int viewH) {
        try {
            cameraClosing = false;
            CameraManager cm = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) { finish(); return; }
            CameraCharacteristics chosen = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics cc = cm.getCameraCharacteristics(id);
                Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    cameraId = id;
                    chosen = cc;
                    break;
                }
            }
            if (cameraId == null) {
                String[] ids = cm.getCameraIdList();
                if (ids.length == 0) { finish(); return; }
                cameraId = ids[0];
                chosen = cm.getCameraCharacteristics(cameraId);
            }
            if (chosen != null) {
                Integer ori = chosen.get(CameraCharacteristics.SENSOR_ORIENTATION);
                sensorOrientation = (ori != null) ? ori : 90;
                Boolean flash = chosen.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                hasFlash = flash != null && flash;
                StreamConfigurationMap map = chosen.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                if (map != null) {
                    previewSize = pickBestSize(map.getOutputSizes(ImageFormat.YUV_420_888));
                }
            }
            runOnUiThread(() -> {
                torchBtn.setVisibility(hasFlash ? View.VISIBLE : View.GONE);
                configurePreviewTransform(viewW, viewH);
            });
            cm.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice cam) {
                    synchronized (QrScanActivity.this) {
                        if (cameraClosing) {
                            try { cam.close(); } catch (Throwable ignored) {}
                            return;
                        }
                        cameraDevice = cam;
                    }
                    startPreviewSession();
                }
                @Override public void onDisconnected(CameraDevice cam) { closeCamera(); }
                @Override public void onError(CameraDevice cam, int error) { closeCamera(); finish(); }
            }, camHandler);
        } catch (Throwable t) {
            Toast.makeText(this, I18n.t("No se pudo abrir la cámara", "Could not open camera"), Toast.LENGTH_SHORT).show();
            finish();
        }
    }

    private static Size pickBestSize(Size[] sizes) {
        if (sizes == null || sizes.length == 0) return new Size(1280, 720);
        Size best = sizes[0];
        int bestDiff = Integer.MAX_VALUE;
        for (Size s : sizes) {
            int w = s.getWidth(), h = s.getHeight();
            if (w >= 640 && w <= 1280 && h >= 480 && h <= 960) {
                int diff = Math.abs(w - 1280) + Math.abs(h - 720);
                if (diff < bestDiff) { bestDiff = diff; best = s; }
            }
        }
        return best;
    }

    @SuppressWarnings("deprecation")
    private void configurePreviewTransform(int viewW, int viewH) {
        if (previewView == null || viewW <= 0 || viewH <= 0) return;
        int rotation = getWindowManager().getDefaultDisplay().getRotation();
        Matrix m = new Matrix();
        RectF viewRect = new RectF(0, 0, viewW, viewH);
        float centerX = viewRect.centerX();
        float centerY = viewRect.centerY();
        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            RectF bufferRect = new RectF(0, 0, previewSize.getHeight(), previewSize.getWidth());
            bufferRect.offset(centerX - bufferRect.centerX(), centerY - bufferRect.centerY());
            m.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL);
            float scale = Math.max(
                    (float) viewH / previewSize.getHeight(),
                    (float) viewW / previewSize.getWidth());
            m.postScale(scale, scale, centerX, centerY);
            m.postRotate(90f * (rotation - 2), centerX, centerY);
        } else {
            int displayDeg = (rotation == Surface.ROTATION_180) ? 180 : 0;
            int rel = (sensorOrientation - displayDeg + 360) % 360;
            int bufW = (rel == 90 || rel == 270) ? previewSize.getHeight() : previewSize.getWidth();
            int bufH = (rel == 90 || rel == 270) ? previewSize.getWidth() : previewSize.getHeight();
            float scaleX = (float) bufW / (float) viewW;
            float scaleY = (float) bufH / (float) viewH;
            float maxScale = Math.max(scaleX, scaleY);
            float sx = scaleX / maxScale;
            float sy = scaleY / maxScale;
            // Fill full portrait viewport without stretching (center crop)
            float invMin = 1f / Math.min(sx, sy);
            m.setScale(sx * invMin, sy * invMin, centerX, centerY);
            if (rotation == Surface.ROTATION_180) {
                m.postRotate(180f, centerX, centerY);
            }
        }
        previewView.setTransform(m);
    }

    @SuppressWarnings("deprecation")
    private void startPreviewSession() {
        try {
            SurfaceTexture st = previewView.getSurfaceTexture();
            if (st == null || cameraDevice == null) return;
            st.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
            Surface previewSurface = new Surface(st);

            imageReader = ImageReader.newInstance(
                    previewSize.getWidth(), previewSize.getHeight(), ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(this::onFrameAvailable, camHandler);

            previewReq = cameraDevice.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            previewReq.addTarget(previewSurface);
            previewReq.addTarget(imageReader.getSurface());
            previewReq.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            previewReq.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON);

            cameraDevice.createCaptureSession(
                    Arrays.asList(previewSurface, imageReader.getSurface()),
                    new CameraCaptureSession.StateCallback() {
                        @Override public void onConfigured(CameraCaptureSession session) {
                            synchronized (QrScanActivity.this) {
                                if (cameraClosing || cameraDevice == null) {
                                    try { session.close(); } catch (Throwable ignored) {}
                                    return;
                                }
                                captureSession = session;
                            }
                            try {
                                session.setRepeatingRequest(previewReq.build(), null, camHandler);
                            } catch (Throwable ignored) {}
                        }
                        @Override public void onConfigureFailed(CameraCaptureSession session) { finish(); }
                    }, camHandler);
        } catch (Throwable t) {
            finish();
        }
    }

    private void onFrameAvailable(ImageReader reader) {
        Image img = null;
        try {
            img = reader.acquireLatestImage();
            if (img == null || foundResult.get()) return;
            long now = System.currentTimeMillis();
            if (now - lastDecodeMs < 55L) return; // ~18 scans/sec — instant yet cool battery
            lastDecodeMs = now;

            int w = img.getWidth();
            int h = img.getHeight();
            Image.Plane yPlane = img.getPlanes()[0];
            ByteBuffer yBuf = yPlane.getBuffer();
            int rowStride = yPlane.getRowStride();
            if (w <= 0 || h <= 0 || rowStride < w) return;

            int need = w * h;
            if (yScratch == null || yScratch.length != need) yScratch = new byte[need];
            if (rowStride == w) {
                yBuf.rewind();
                if (yBuf.remaining() < need) return;
                yBuf.get(yScratch, 0, need);
            } else {
                int limit = yBuf.limit();
                for (int r = 0; r < h; r++) {
                    int pos = r * rowStride;
                    if (pos < 0 || pos + w > limit) return;
                    yBuf.position(pos);
                    yBuf.get(yScratch, r * w, w);
                }
            }

            // Decode full luma frame cleanly (QR codes are orientation-invariant)
            PlanarYUVLuminanceSource src = new PlanarYUVLuminanceSource(
                    yScratch, w, h, 0, 0, w, h, false);
            BinaryBitmap bmp = new BinaryBitmap(new HybridBinarizer(src));
            Result res = null;
            try {
                res = qrReader.decode(bmp, qrHints);
            } catch (Throwable ignored) {
                qrReader.reset();
            }
            if (res != null && res.getText() != null && !res.getText().trim().isEmpty()) {
                if (foundResult.compareAndSet(false, true)) {
                    final String text = res.getText().trim();
                    runOnUiThread(() -> {
                        if (previewView != null) previewView.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
                        Intent out = new Intent();
                        out.putExtra("SCAN_RESULT", text);
                        setResult(RESULT_OK, out);
                        finish();
                    });
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (img != null) img.close();
        }
    }

    private void toggleTorch() {
        if (!hasFlash || captureSession == null || previewReq == null) return;
        torchOn = !torchOn;
        try {
            previewReq.set(CaptureRequest.FLASH_MODE,
                    torchOn ? CameraMetadata.FLASH_MODE_TORCH : CameraMetadata.FLASH_MODE_OFF);
            captureSession.setRepeatingRequest(previewReq.build(), null, camHandler);
            styleTorchBtn();
        } catch (Throwable ignored) {}
    }

    private void styleTorchBtn() {
        torchBtn.setTextColor(torchOn ? Color.WHITE : Color.rgb(215, 220, 230));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(torchOn ? COL_CRIMSON : Color.argb(185, 17, 19, 25));
        bg.setStroke(1, torchOn ? COL_CRIMSON : Color.argb(60, 255, 255, 255));
        bg.setCornerRadius(dp(10));
        torchBtn.setBackground(bg);
    }

    private synchronized void closeCamera() {
        cameraClosing = true;
        // The torch goes out with the camera; this can run on the camera thread.
        runOnUiThread(() -> {
            if (!torchOn) return;
            torchOn = false;
            styleTorchBtn();
        });
        try { if (captureSession != null) { captureSession.close(); captureSession = null; } } catch (Throwable ignored) {}
        try { if (cameraDevice != null) { cameraDevice.close(); cameraDevice = null; } } catch (Throwable ignored) {}
        try { if (imageReader != null) { imageReader.close(); imageReader = null; } } catch (Throwable ignored) {}
    }

    private Button makePillBtn(String text, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(Color.rgb(235, 237, 242));
        b.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        b.setPadding(dp(16), 0, dp(16), 0);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.argb(185, 17, 19, 25));
        bg.setStroke(1, Color.argb(60, 255, 255, 255));
        bg.setCornerRadius(dp(10));
        b.setBackground(bg);
        b.setOnClickListener(click);
        b.setLayoutParams(new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(42)));
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
