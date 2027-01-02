package com.blooddesk.app;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.media.MediaCodec;
import android.media.MediaFormat;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.Choreographer;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.widget.FrameLayout;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Hardware GPU Zero-Copy Remote Viewport:
 * - Primary path: Hardware `MediaCodec("video/avc")` decoding directly to a GPU `TextureView` `Surface`
 *   with `KEY_LOW_LATENCY = 1` (API 30+), dedicated output drain thread, and 120 FPS GPU `Matrix` zoom/pan.
 * - Fallback path: Lossless `DeflateRaw` tiles or merged Baseline JPEG drawn on the transparent overlay layer.
 * - Zero artificial giant painted cursor — displays ONLY the crisp native Windows pointer in the video stream.
 * - Direct simultaneous 2-finger pinch-zoom (1.0x-8.0x) + 2-finger pan + 3-finger smooth scroll + edge rail.
 */
public final class RemoteSurfaceView extends FrameLayout implements TextureView.SurfaceTextureListener {
    public interface InputSink {
        boolean isControlEnabled();
        void onMouseMove(int x, int y, int screenW, int screenH);
        void onMouseButton(int button, boolean down);
        void onMouseWheel(int deltaY);
        void onZoomChanged(float zoom);
        void onH264FallbackRequested();
        void onRequestKeyframe();
    }

    private static final float MIN_ZOOM = 1.0f;
    private static final float MAX_ZOOM = 8.0f;
    private static final long LOCAL_CURSOR_TIMEOUT_MS = 2500L;

    private final InputSink sink;
    private final TextureView videoView;
    private final OverlayView overlayView;
    private final Matrix videoMatrix = new Matrix();

    private final Paint blitPaint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Paint ripplePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint railTrackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint railThumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint lpRingPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint cursorFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint cursorStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path cursorPath = new Path();
    private final Rect srcRect = new Rect();
    private final RectF dstRect = new RectF();
    private final RectF railRect = new RectF();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Object frameLock = new Object();
    private final Object codecLock = new Object();
    private final Object lifecycleLock = new Object();
    private boolean codecReleasing;
    private final BitmapFactory.Options jpegOpts = new BitmapFactory.Options();
    private final AtomicBoolean vsyncQueued = new AtomicBoolean(false);
    private final Runnable longPressTask;
    private final Runnable hideLocalCursorTask;
    private final Choreographer.FrameCallback vsyncCallback;

    // Hardware H.264 MediaCodec state
    private volatile Surface videoSurface;
    private MediaCodec h264Codec;
    private Thread drainThread;
    private volatile boolean drainRunning = false;
    private volatile boolean h264Mode = false;
    private int decW = 0;
    private int decH = 0;
    private boolean decWaitingKey = true;
    private long decPtsUs = 0L;
    private byte[] pendingKeyData;
    private int pendingKeyW = 0;
    private int pendingKeyH = 0;
    private long lastKeyReqMs = 0L;

    // Fallback bitmap state (used only in RAW lossless / JPEG fallback mode)
    private Bitmap bitmap;
    private Canvas backCanvas;
    private volatile int remoteW;
    private volatile int remoteH;

    // Mode & preferences
    private volatile boolean touchMode = false;
    private volatile boolean canvasLocked = false;
    private volatile boolean dragLocked = false;
    private volatile boolean autoFollow = true;
    private volatile boolean scrollRailEnabled = true;
    private volatile boolean localCursorEnabled = true;
    private volatile boolean hapticsEnabled = true;
    private volatile boolean imeOpen = false;
    private volatile float pointerGain = 1.0f;

    // Logical cursor coordinates in remote pixels (optional zero-RTT local arrow in trackpad mode)
    private float curPxX = 0f;
    private float curPxY = 0f;
    private boolean cursorInitialized = false;
    private volatile long lastLocalCursorMoveMs = 0L;

    // Camera zoom & pan
    private float zoom = 1.0f;
    private float targetZoom = 1.0f;
    private float panX = 0f;
    private float panY = 0f;
    private float targetPanX = 0f;
    private float targetPanY = 0f;
    private boolean animatingCamera = false;

    // Subtle touch feedback effects
    private float rippleX = -1f;
    private float rippleY = -1f;
    private long rippleTimeMs = 0L;
    private boolean lpProgressActive = false;
    private float lpX = 0f;
    private float lpY = 0f;
    private long lpStartMs = 0L;
    private boolean scrollingOnRail = false;
    private float railLastY = 0f;
    private float railThumbPos = 0.5f;

    // Multi-touch gesture state
    private float downX, downY;
    private float lastX, lastY;
    private float prevMidX, prevMidY;
    private float prevSpan;
    private float threeFingerY;
    private float scrollAccum;
    private float twoFingerTravel;
    private long downTimeMs;
    private long lastTapUpMs;
    private long twoFingerDownMs;
    private boolean moved;
    private boolean longPressed;
    private boolean multiTouchUsed;
    private boolean threeFingerUsed;
    private boolean doubleTapDragging;
    private boolean touchDirectDragging;
    private long lastMoveSentMs;

    private final class OverlayView extends View {
        OverlayView(Context ctx) {
            super(ctx);
            setWillNotDraw(false);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            int vw = getWidth();
            int vh = getHeight();
            if (vw <= 0 || vh <= 0) return;

            if (!h264Mode) {
                canvas.drawColor(Color.rgb(6, 6, 8));
                synchronized (frameLock) {
                    if (bitmap != null && !bitmap.isRecycled() && remoteW > 0 && remoteH > 0) {
                        computeDstRect(vw, vh, remoteW, remoteH, dstRect);
                        canvas.drawBitmap(bitmap, srcRect, dstRect, blitPaint);
                    }
                }
            }

            float dens = getResources().getDisplayMetrics().density;

            if (lpProgressActive) {
                float elapsed = Math.min(1f, (System.currentTimeMillis() - lpStartMs) / 420f);
                float r = 20f * dens;
                RectF oval = new RectF(lpX - r, lpY - r, lpX + r, lpY + r);
                canvas.drawArc(oval, -90f, 360f * elapsed, false, lpRingPaint);
            }

            long age = System.currentTimeMillis() - rippleTimeMs;
            if (rippleX >= 0f && age >= 0 && age < 220L) {
                float t = age / 220f;
                int alpha = (int) ((1f - t) * 185f);
                ripplePaint.setColor(Color.argb(alpha, 239, 35, 74));
                float r = (5f + t * 18f) * dens;
                canvas.drawCircle(rippleX, rippleY, r, ripplePaint);
            }

            int remW = remoteW;
            int remH = remoteH;
            if (localCursorEnabled && !touchMode && cursorInitialized && remW > 0 && remH > 0
                    && lastLocalCursorMoveMs > 0L
                    && (SystemClock.uptimeMillis() - lastLocalCursorMoveMs) < LOCAL_CURSOR_TIMEOUT_MS) {
                // Recompute so H.264 mode always aligns with zoom/pan transforms.
                computeDstRect(vw, vh, remW, remH, dstRect);
                float cx = dstRect.left + (curPxX / remW) * dstRect.width();
                float cy = dstRect.top + (curPxY / remH) * dstRect.height();
                drawLocalCursor(canvas, cx, cy, dens);
            }

            if (scrollRailEnabled && remoteW > 0 && remoteH > 0) {
                float rw = 4.5f * dens;
                float pad = 6f * dens;
                float rh = Math.min(vh * 0.36f, 180f * dens);
                float top = (vh - rh) * 0.5f;
                railRect.set(vw - pad - rw, top, vw - pad, top + rh);
                canvas.drawRoundRect(railRect, rw, rw, railTrackPaint);
                float th = Math.max(24f * dens, rh * 0.24f);
                float ty = top + (rh - th) * railThumbPos;
                railThumbPaint.setAlpha(scrollingOnRail ? 235 : 105);
                canvas.drawRoundRect(railRect.left, ty, railRect.right, ty + th, rw, rw, railThumbPaint);
            }
        }
    }

    public RemoteSurfaceView(Context ctx, InputSink sink) {
        super(ctx);
        this.sink = sink;
        this.jpegOpts.inPreferredConfig = Bitmap.Config.ARGB_8888;
        setBackgroundColor(Color.rgb(6, 6, 8));

        ripplePaint.setStyle(Paint.Style.STROKE);
        ripplePaint.setStrokeWidth(2.8f);
        lpRingPaint.setStyle(Paint.Style.STROKE);
        lpRingPaint.setStrokeWidth(4.0f);
        lpRingPaint.setColor(Color.rgb(239, 35, 74));

        railTrackPaint.setStyle(Paint.Style.FILL);
        railTrackPaint.setColor(Color.argb(64, 25, 27, 36));
        railThumbPaint.setStyle(Paint.Style.FILL);
        railThumbPaint.setColor(Color.argb(145, 217, 20, 58));

        cursorFillPaint.setStyle(Paint.Style.FILL);
        cursorFillPaint.setColor(Color.WHITE);
        cursorStrokePaint.setStyle(Paint.Style.STROKE);
        cursorStrokePaint.setColor(Color.rgb(11, 12, 14));
        cursorStrokePaint.setStrokeJoin(Paint.Join.ROUND);
        cursorStrokePaint.setStrokeCap(Paint.Cap.ROUND);

        videoView = new TextureView(ctx);
        videoView.setSurfaceTextureListener(this);
        videoView.setOpaque(false);
        addView(videoView, new LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT));

        overlayView = new OverlayView(ctx);
        addView(overlayView, new LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT));
        this.hideLocalCursorTask = () -> overlayView.invalidate();

        this.vsyncCallback = frameTimeNanos -> {
            vsyncQueued.set(false);
            boolean keep = false;
            if (animatingCamera) {
                zoom += (targetZoom - zoom) * 0.38f;
                panX += (targetPanX - panX) * 0.38f;
                panY += (targetPanY - panY) * 0.38f;
                if (Math.abs(targetZoom - zoom) < 0.01f
                        && Math.abs(targetPanX - panX) < 1f
                        && Math.abs(targetPanY - panY) < 1f) {
                    zoom = targetZoom;
                    panX = targetPanX;
                    panY = targetPanY;
                    animatingCamera = false;
                } else {
                    keep = true;
                }
                sink.onZoomChanged(zoom);
            }
            if (lpProgressActive || (rippleX >= 0f && System.currentTimeMillis() - rippleTimeMs < 220L)) {
                keep = true;
            }
            applyVideoTransformOnUi();
            overlayView.invalidate();
            if (keep) requestRender();
        };

        this.longPressTask = () -> {
            lpProgressActive = false;
            if (!moved && !multiTouchUsed && this.sink.isControlEnabled()) {
                longPressed = true;
                haptic(HapticFeedbackConstants.LONG_PRESS);
                this.sink.onMouseButton(1, true);
                this.sink.onMouseButton(1, false);
                triggerRipple();
            }
        };

        setFocusable(true);
        setFocusableInTouchMode(true);
    }

    public void applyPrefs(UiPrefs p) {
        this.touchMode = p.touchMode;
        this.canvasLocked = p.lockCanvas;
        this.autoFollow = p.autoFollowCursor;
        this.scrollRailEnabled = p.scrollRail;
        this.localCursorEnabled = p.localCursor;
        this.hapticsEnabled = p.haptics;
        this.pointerGain = p.pointerGainMultiplier();
        if (!p.localCursor) {
            lastLocalCursorMoveMs = 0L;
            overlayView.removeCallbacks(hideLocalCursorTask);
        }
        requestRender();
    }

    public boolean isTouchMode() { return touchMode; }
    public float getZoom() { return zoom; }
    public boolean isH264Active() { return h264Mode; }
    public void setImeOpen(boolean open) { this.imeOpen = open; }

    public void setDragLocked(boolean locked) {
        if (this.dragLocked != locked) {
            this.dragLocked = locked;
            if (sink.isControlEnabled()) sink.onMouseButton(0, locked);
            requestRender();
        }
    }

    public boolean isDragLocked() { return dragLocked; }

    /** Releases hardware MediaCodec cleanly on disconnect or activity destroy. */
    public void resetDecoder() {
        synchronized (lifecycleLock) {
            releaseCodec();
            synchronized (codecLock) {
                pendingKeyData = null;
                pendingKeyW = 0;
                pendingKeyH = 0;
                h264Mode = false;
            }
        }
        lastLocalCursorMoveMs = 0L;
        overlayView.removeCallbacks(hideLocalCursorTask);
        requestRender();
    }

    /** Zero-copy GPU decode entry point called directly from BdkClient RX thread. */
    public void submitH264Frame(int w, int h, boolean isKey, byte[] data, int off, int len) {
        if (remoteW != w || remoteH != h) {
            float nx = (remoteW > 0 && cursorInitialized) ? (curPxX / remoteW) : 0.5f;
            float ny = (remoteH > 0 && cursorInitialized) ? (curPxY / remoteH) : 0.5f;
            remoteW = w;
            remoteH = h;
            curPxX = nx * w;
            curPxY = ny * h;
            cursorInitialized = true;
        }

        boolean switchedToH264 = !h264Mode;
        h264Mode = true;
        boolean needKeyReq = false;
        boolean needStart = false;
        boolean doFeed = false;
        boolean feedIsKey = isKey;

        synchronized (codecLock) {
            if (videoSurface == null) {
                if (isKey) {
                    pendingKeyData = Arrays.copyOfRange(data, off, off + len);
                    pendingKeyW = w;
                    pendingKeyH = h;
                }
                return;
            }
            if (h264Codec == null || decW != w || decH != h) {
                if (!isKey) {
                    needKeyReq = allowKeyReqLocked();
                } else {
                    needStart = true;
                }
            }
        }

        if (needStart) {
            synchronized (lifecycleLock) {
                if (!startCodec(w, h, data, off, len)) {
                    boolean notifyFallback = false;
                    synchronized (codecLock) {
                        if (videoSurface != null) {
                            h264Mode = false;
                            notifyFallback = true;
                        }
                    }
                    if (notifyFallback) sink.onH264FallbackRequested();
                    return;
                }
                switchedToH264 = true;
            }
        }

        if (!needKeyReq) {
            synchronized (codecLock) {
                if (h264Codec != null && !codecReleasing) {
                    if (decWaitingKey) {
                        if (!isKey) {
                            needKeyReq = allowKeyReqLocked();
                        } else {
                            decWaitingKey = false;
                            doFeed = true;
                            feedIsKey = true;
                        }
                    } else {
                        doFeed = true;
                    }
                }
            }
        }

        if (doFeed) {
            needKeyReq = feedCodec(data, off, len, feedIsKey);
        }

        if (needKeyReq) sink.onRequestKeyframe();
        if (switchedToH264) {
            requestRender();
        }
    }

    private boolean allowKeyReqLocked() {
        long nowMs = System.currentTimeMillis();
        if (nowMs - lastKeyReqMs > 600L) {
            lastKeyReqMs = nowMs;
            return true;
        }
        return false;
    }

    private static void extractAndSetCsd(MediaFormat fmt, byte[] data, int off, int len) {
        int end = off + len;
        int i = off;
        while (i + 4 < end) {
            int sc = 0;
            if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 && data[i + 3] == 1) sc = 4;
            else if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1) sc = 3;
            if (sc == 0) { i++; continue; }
            int ntype = data[i + sc] & 0x1F;
            int next = i + sc + 1;
            while (next + 3 < end) {
                if (data[next] == 0 && data[next + 1] == 0 &&
                        (data[next + 2] == 1 || (data[next + 2] == 0 && data[next + 3] == 1))) {
                    break;
                }
                next++;
            }
            if (next + 3 >= end) next = end;
            if (ntype == 7) {
                fmt.setByteBuffer("csd-0", ByteBuffer.wrap(Arrays.copyOfRange(data, i, next)));
            } else if (ntype == 8) {
                fmt.setByteBuffer("csd-1", ByteBuffer.wrap(Arrays.copyOfRange(data, i, next)));
            }
            i = next;
        }
    }

    private boolean startCodec(int w, int h, byte[] keyData, int keyOff, int keyLen) {
        releaseCodec();
        Surface surface;
        synchronized (codecLock) {
            surface = videoSurface;
        }
        if (surface == null) return false;
        // Tier 0: low-latency + 120Hz + vendor hints; Tier 1: standard low-latency 60Hz (keeps KEY_LOW_LATENCY=1!); Tier 2: bare fallback.
        for (int attempt = 0; attempt < 3; attempt++) {
            MediaCodec codec = null;
            try {
                codec = MediaCodec.createDecoderByType("video/avc");
                MediaFormat fmt = MediaFormat.createVideoFormat("video/avc", w, h);
                if (keyData != null && keyLen > 8) {
                    extractAndSetCsd(fmt, keyData, keyOff, keyLen);
                }
                if (attempt <= 1) {
                    fmt.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, Math.max(512 * 1024, w * h / 2));
                    fmt.setInteger(MediaFormat.KEY_PRIORITY, 0);
                    fmt.setInteger(MediaFormat.KEY_OPERATING_RATE, attempt == 0 ? 120 : 60);
                    if (Build.VERSION.SDK_INT >= 30) {
                        fmt.setInteger(MediaFormat.KEY_LOW_LATENCY, 1);
                    }
                    if (attempt == 0) {
                        fmt.setInteger("vendor.qti-ext-dec-low-latency.enable", 1);
                        fmt.setInteger("vendor.low-latency.enable", 1);
                    }
                }
                codec.configure(fmt, surface, null, 0);
                codec.start();
                synchronized (codecLock) {
                    h264Codec = codec;
                    decW = w;
                    decH = h;
                    decWaitingKey = true;
                    decPtsUs = 0L;
                    startDrainThreadLocked(codec);
                }
                return true;
            } catch (Throwable t) {
                if (codec != null) {
                    try { codec.release(); } catch (Throwable ignored) {}
                }
            }
        }
        releaseCodec();
        return false;
    }

    private boolean feedCodec(byte[] data, int off, int len, boolean isKey) {
        MediaCodec codec;
        synchronized (codecLock) {
            codec = h264Codec;
            if (codec == null || codecReleasing) return allowKeyReqLocked();
        }
        try {
            // Never drop IDR keyframes due to brief decoder contention; keep P-frames ultra-snappy (4 ms max wait).
            // Run blocking dequeueInputBuffer outside codecLock so teardown/drain never stall or deadlock.
            int inIdx = codec.dequeueInputBuffer(isKey ? 25_000L : 4_000L);
            if (inIdx >= 0) {
                ByteBuffer inBuf = codec.getInputBuffer(inIdx);
                if (inBuf != null && inBuf.capacity() >= len) {
                    long pts;
                    synchronized (codecLock) {
                        if (h264Codec != codec || codecReleasing) return allowKeyReqLocked();
                        decPtsUs += 16_667L;
                        pts = decPtsUs;
                    }
                    inBuf.clear();
                    inBuf.put(data, off, len);
                    int flags = isKey ? MediaCodec.BUFFER_FLAG_KEY_FRAME : 0;
                    codec.queueInputBuffer(inIdx, 0, len, pts, flags);
                    return false;
                } else {
                    codec.queueInputBuffer(inIdx, 0, 0, 0L, 0);
                    synchronized (codecLock) {
                        decWaitingKey = true;
                        return allowKeyReqLocked();
                    }
                }
            } else {
                synchronized (codecLock) {
                    decWaitingKey = true;
                    return allowKeyReqLocked();
                }
            }
        } catch (Throwable t) {
            releaseCodecIfCurrent(codec);
            synchronized (codecLock) {
                decWaitingKey = true;
                return allowKeyReqLocked();
            }
        }
    }

    private void startDrainThreadLocked(final MediaCodec codec) {
        drainRunning = true;
        drainThread = new Thread(() -> {
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            while (drainRunning) {
                try {
                    int latestIdx = codec.dequeueOutputBuffer(info, 4_000L);
                    if (latestIdx >= 0) {
                        // Drop any queued stale frames so phone always renders the freshest live frame with zero lag!
                        int nextIdx;
                        while ((nextIdx = codec.dequeueOutputBuffer(info, 0L)) >= 0) {
                            codec.releaseOutputBuffer(latestIdx, false);
                            latestIdx = nextIdx;
                        }
                        // Hint immediate presentation timestamp so SurfaceFlinger latches on the very next VSync!
                        codec.releaseOutputBuffer(latestIdx, System.nanoTime());
                    }
                } catch (Throwable ignored) {
                    boolean needKeyReq = false;
                    boolean shouldRelease = false;
                    if (drainRunning) {
                        synchronized (codecLock) {
                            if (codec == h264Codec && !codecReleasing) {
                                drainRunning = false;
                                drainThread = null;
                                h264Codec = null;
                                decW = 0;
                                decH = 0;
                                decWaitingKey = true;
                                shouldRelease = true;
                                needKeyReq = allowKeyReqLocked();
                            }
                        }
                    }
                    if (shouldRelease) {
                        try { codec.stop(); } catch (Throwable ignored2) {}
                        try { codec.release(); } catch (Throwable ignored2) {}
                    }
                    if (shouldRelease && needKeyReq) {
                        sink.onRequestKeyframe();
                    }
                    break;
                }
            }
        }, "blooddesk-vdec-out");
        drainThread.setPriority(Thread.MAX_PRIORITY);
        drainThread.start();
    }

    private void releaseCodecIfCurrent(MediaCodec target) {
        synchronized (lifecycleLock) {
            synchronized (codecLock) {
                if (h264Codec != target) return;
            }
            releaseCodec();
        }
    }

    private void releaseCodec() {
        Thread dt;
        MediaCodec c;
        synchronized (codecLock) {
            drainRunning = false;
            codecReleasing = true;
            dt = drainThread;
            drainThread = null;
            c = h264Codec;
            h264Codec = null;
            decW = 0;
            decH = 0;
            decWaitingKey = true;
        }
        try {
            if (dt != null && dt != Thread.currentThread()) {
                dt.interrupt();
                try { dt.join(250L); } catch (InterruptedException ignored) {}
            }
            if (c != null) {
                try { c.stop(); } catch (Throwable ignored) {}
                try { c.release(); } catch (Throwable ignored) {}
            }
        } finally {
            synchronized (codecLock) {
                codecReleasing = false;
            }
        }
    }

    private void applyVideoTransformOnUi() {
        int vw = getWidth();
        int vh = getHeight();
        if (vw <= 0 || vh <= 0 || remoteW <= 0 || remoteH <= 0) return;
        computeDstRect(vw, vh, remoteW, remoteH, dstRect);
        if (h264Mode && videoView.isAvailable()) {
            boolean fillsView = (dstRect.left <= 0.5f && dstRect.top <= 0.5f
                    && dstRect.right >= vw - 0.5f && dstRect.bottom >= vh - 0.5f);
            videoView.setOpaque(fillsView);
            videoView.setVisibility(View.VISIBLE);
            float sx = dstRect.width() / (float) vw;
            float sy = dstRect.height() / (float) vh;
            videoMatrix.reset();
            videoMatrix.setScale(sx, sy);
            videoMatrix.postTranslate(dstRect.left, dstRect.top);
            videoView.setTransform(videoMatrix);
        } else if (!h264Mode) {
            videoView.setVisibility(View.INVISIBLE);
        }
    }

    public void triggerRightClickAtCursor() {
        if (!sink.isControlEnabled()) return;
        sendCursorNow();
        haptic(HapticFeedbackConstants.KEYBOARD_TAP);
        sink.onMouseButton(1, true);
        sink.onMouseButton(1, false);
        triggerRipple();
    }

    public void moveCursorFromOverlay(float viewX, float viewY) {
        if (remoteW <= 0 || remoteH <= 0 || dstRect.width() <= 0f || dstRect.height() <= 0f) return;
        mapDirectPoint(viewX, viewY);
        autoFollowIfZoomed();
        sendCursorNow();
        requestRender();
    }

    public void stepZoom(float factor) {
        float next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, targetZoom * factor));
        if (next <= 1.06f) {
            resetZoom();
            return;
        }
        zoomToCursor(next);
    }

    public void toggleFitOrFill() {
        if (zoom > 1.15f) resetZoom();
        else zoomToCursor(computeFillZoom());
    }

    public void setZoomExact(float z) {
        if (z <= 1.04f) resetZoom();
        else zoomToCursor(z);
    }

    public void zoomToCursor(float nextZoom) {
        int vw = getWidth();
        int vh = getHeight();
        if (vw <= 0 || vh <= 0 || remoteW <= 0 || remoteH <= 0) {
            targetZoom = nextZoom; zoom = nextZoom;
            sink.onZoomChanged(zoom);
            requestRender();
            return;
        }
        float clamped = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, nextZoom));
        float baseScale = Math.min((float) vw / remoteW, (float) vh / remoteH);
        float dw = remoteW * baseScale * clamped;
        float dh = remoteH * baseScale * clamped;
        float normX = curPxX / Math.max(1f, remoteW);
        float normY = curPxY / Math.max(1f, remoteH);
        targetZoom = clamped;
        targetPanX = (0.5f - normX) * dw;
        targetPanY = (0.5f - normY) * dh;
        animatingCamera = true;
        requestRender();
    }

    public void centerCursorForKeyboard() {
        // Re-center viewport gently on the active text cursor once soft keyboard shrinks the view height.
        float z = (zoom < 1.35f) ? Math.min(2.4f, computeFillZoom()) : zoom;
        zoomToCursor(z);
    }

    public void centerCameraOnCursor() {
        if (zoom <= 1.05f) {
            float fill = computeFillZoom();
            if (fill > 1.35f) {
                zoomToCursor(Math.min(3.0f, fill));
                return;
            }
        }
        zoomToCursor(zoom);
    }

    public void resetZoom() {
        targetZoom = 1.0f;
        targetPanX = 0f;
        targetPanY = 0f;
        animatingCamera = true;
        requestRender();
    }

    private float computeFillZoom() {
        int vw = getWidth();
        int vh = getHeight();
        if (vw <= 0 || vh <= 0 || remoteW <= 0 || remoteH <= 0) return 2.2f;
        float fitScale = Math.min((float) vw / remoteW, (float) vh / remoteH);
        float fillScale = Math.max((float) vw / remoteW, (float) vh / remoteH);
        return Math.min(4.5f, Math.max(1.8f, (fillScale / Math.max(0.0001f, fitScale)) * 0.88f));
    }

    public void resizeBitmap(int w, int h) {
        float nx = (remoteW > 0 && cursorInitialized) ? (curPxX / remoteW) : 0.5f;
        float ny = (remoteH > 0 && cursorInitialized) ? (curPxY / remoteH) : 0.5f;
        remoteW = w;
        remoteH = h;
        curPxX = nx * w;
        curPxY = ny * h;
        cursorInitialized = true;
        if (!h264Mode) {
            ensureFallbackBitmap(w, h);
        }
        requestRender();
    }

    private void ensureFallbackBitmap(int w, int h) {
        synchronized (frameLock) {
            if (bitmap == null || bitmap.isRecycled() || bitmap.getWidth() != w || bitmap.getHeight() != h) {
                if (bitmap != null) bitmap.recycle();
                bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
                backCanvas = new Canvas(bitmap);
                srcRect.set(0, 0, w, h);
            }
        }
    }

    public void runWithFrameLock(Runnable work) {
        synchronized (frameLock) {
            work.run();
        }
    }

    public void blitTile(int x0, int y0, int tw, int th, int[] argb) {
        h264Mode = false;
        if (remoteW <= 0 || remoteH <= 0) return;
        ensureFallbackBitmap(remoteW, remoteH);
        synchronized (frameLock) {
            if (bitmap != null && !bitmap.isRecycled() && x0 + tw <= remoteW && y0 + th <= remoteH) {
                bitmap.setPixels(argb, 0, tw, x0, y0, tw, th);
            }
        }
    }

    public void blitJpegRect(int x, int y, byte[] data, int off, int len) {
        h264Mode = false;
        if (remoteW <= 0 || remoteH <= 0) return;
        ensureFallbackBitmap(remoteW, remoteH);
        Bitmap decoded = BitmapFactory.decodeByteArray(data, off, len, jpegOpts);
        if (decoded == null) return;
        try {
            synchronized (frameLock) {
                if (backCanvas != null && bitmap != null && !bitmap.isRecycled()) {
                    backCanvas.drawBitmap(decoded, x, y, null);
                }
            }
        } finally {
            decoded.recycle();
        }
    }

    public void present() {
        if (!h264Mode) requestRender();
    }

    private void requestRender() {
        if (vsyncQueued.compareAndSet(false, true)) {
            mainHandler.post(() -> Choreographer.getInstance().postFrameCallback(vsyncCallback));
        }
    }

    private void haptic(int kind) {
        if (hapticsEnabled) performHapticFeedback(kind);
    }

    private void triggerRipple() {
        if (dstRect.width() > 0f && dstRect.height() > 0f && remoteW > 0 && remoteH > 0) {
            rippleX = dstRect.left + (curPxX / remoteW) * dstRect.width();
            rippleY = dstRect.top + (curPxY / remoteH) * dstRect.height();
            rippleTimeMs = System.currentTimeMillis();
            requestRender();
        }
    }

    private void drawLocalCursor(Canvas canvas, float cx, float cy, float dens) {
        cursorPath.reset();
        cursorPath.moveTo(cx, cy);
        cursorPath.lineTo(cx, cy + 12.4f * dens);
        cursorPath.lineTo(cx + 3.1f * dens, cy + 9.3f * dens);
        cursorPath.lineTo(cx + 5.4f * dens, cy + 14.0f * dens);
        cursorPath.lineTo(cx + 7.4f * dens, cy + 13.2f * dens);
        cursorPath.lineTo(cx + 5.1f * dens, cy + 8.6f * dens);
        cursorPath.lineTo(cx + 9.3f * dens, cy + 8.6f * dens);
        cursorPath.close();
        cursorStrokePaint.setStrokeWidth(1.3f * dens);
        canvas.drawPath(cursorPath, cursorStrokePaint);
        canvas.drawPath(cursorPath, cursorFillPaint);
    }

    private void computeDstRect(int vw, int vh, int rw, int rh, RectF out) {
        float baseScale = Math.min((float) vw / rw, (float) vh / rh);
        float dw = rw * baseScale * zoom;
        float dh = rh * baseScale * zoom;
        float maxPanX = Math.max(0f, (dw - vw) * 0.5f);
        float maxPanY = Math.max(0f, (dh - vh) * 0.5f);
        panX = Math.max(-maxPanX, Math.min(maxPanX, panX));
        panY = Math.max(-maxPanY, Math.min(maxPanY, panY));
        float left = (vw - dw) * 0.5f + panX;
        float top = (vh - dh) * 0.5f + panY;
        out.set(left, top, left + dw, top + dh);
    }

    private void snapCursorIntoViewIfOffscreen() {
        if (dstRect.width() <= 0f || remoteW <= 0 || remoteH <= 0) return;
        float cx = dstRect.left + (curPxX / remoteW) * dstRect.width();
        float cy = dstRect.top + (curPxY / remoteH) * dstRect.height();
        if (cx < 0f || cx > getWidth() || cy < 0f || cy > getHeight()) {
            mapDirectPoint(getWidth() * 0.5f, getHeight() * 0.5f);
            sendCursorNow();
        }
    }

    private void autoFollowIfZoomed() {
        if (!autoFollow || canvasLocked || zoom <= 1.05f || dstRect.width() <= 0f || remoteW <= 0 || remoteH <= 0) return;
        int vw = getWidth();
        int vh = getHeight();
        if (vw <= 0 || vh <= 0) return;

        float cx = dstRect.left + (curPxX / remoteW) * dstRect.width();
        float cy = dstRect.top + (curPxY / remoteH) * dstRect.height();
        float marginX = vw * 0.16f;
        float marginY = vh * 0.16f;

        if (cx < marginX) panX += (marginX - cx);
        else if (cx > vw - marginX) panX -= (cx - (vw - marginX));

        if (cy < marginY) panY += (marginY - cy);
        else if (cy > vh - marginY) panY -= (cy - (vh - marginY));

        targetPanX = panX;
        targetPanY = panY;
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (remoteW <= 0 || remoteH <= 0) return true;

        int action = ev.getActionMasked();
        int count = ev.getPointerCount();
        float dens = getResources().getDisplayMetrics().density;
        float slop = 9f * dens;
        float railHitZone = 30f * dens;

        // 1. Optional Right-Edge 1-Thumb Scroll Rail
        if (action == MotionEvent.ACTION_DOWN && scrollRailEnabled && count == 1
                && ev.getX() >= getWidth() - railHitZone
                && ev.getY() >= railRect.top - 20f * dens
                && ev.getY() <= railRect.bottom + 20f * dens) {
            scrollingOnRail = true;
            railLastY = ev.getY();
            haptic(HapticFeedbackConstants.KEYBOARD_TAP);
            requestRender();
            return true;
        }
        if (scrollingOnRail) {
            if (action == MotionEvent.ACTION_MOVE) {
                float dy = ev.getY() - railLastY;
                if (Math.abs(dy) >= 7f * dens) {
                    railLastY = ev.getY();
                    railThumbPos = Math.max(0f, Math.min(1f, (ev.getY() - railRect.top) / Math.max(1f, railRect.height())));
                    if (sink.isControlEnabled()) sink.onMouseWheel(dy > 0 ? -120 : 120);
                    requestRender();
                }
            } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                scrollingOnRail = false;
                railThumbPos = 0.5f;
                requestRender();
            }
            return true;
        }

        if (action == MotionEvent.ACTION_DOWN) {
            animatingCamera = false;
            downX = ev.getX(); downY = ev.getY();
            lastX = downX; lastY = downY;
            downTimeMs = System.currentTimeMillis();
            moved = false;
            longPressed = false;
            multiTouchUsed = false;
            threeFingerUsed = false;
            doubleTapDragging = false;
            touchDirectDragging = false;
            lpProgressActive = false;

            if (!touchMode && sink.isControlEnabled() && (downTimeMs - lastTapUpMs) < 260L) {
                doubleTapDragging = true;
                sink.onMouseButton(0, true);
                haptic(HapticFeedbackConstants.KEYBOARD_TAP);
            } else if (sink.isControlEnabled()) {
                if (touchMode) {
                    mapDirectPoint(downX, downY);
                    sendCursorNow();
                }
                // 1-finger long-press triggers Right-Click cleanly in BOTH Touch and Mouse modes!
                lpProgressActive = true;
                lpX = downX; lpY = downY;
                lpStartMs = downTimeMs;
                mainHandler.removeCallbacks(longPressTask);
                mainHandler.postDelayed(longPressTask, 420L);
                requestRender();
            }
        } else if (action == MotionEvent.ACTION_POINTER_DOWN) {
            moved = true;
            multiTouchUsed = true;
            lpProgressActive = false;
            mainHandler.removeCallbacks(longPressTask);
            if (doubleTapDragging) {
                doubleTapDragging = false;
                sink.onMouseButton(0, false);
            }
            if (touchDirectDragging) {
                touchDirectDragging = false;
                sink.onMouseButton(0, false);
            }
            if (count == 2) {
                twoFingerDownMs = System.currentTimeMillis();
                twoFingerTravel = 0f;
                prevMidX = (ev.getX(0) + ev.getX(1)) * 0.5f;
                prevMidY = (ev.getY(0) + ev.getY(1)) * 0.5f;
                prevSpan = (float) Math.hypot(ev.getX(1) - ev.getX(0), ev.getY(1) - ev.getY(0));
            } else if (count >= 3) {
                threeFingerUsed = true;
                threeFingerY = (ev.getY(0) + ev.getY(1) + ev.getY(2)) / 3f;
                scrollAccum = 0f;
            }
        } else if (action == MotionEvent.ACTION_MOVE) {
            if (count == 1 && !multiTouchUsed) {
                float x = ev.getX();
                float y = ev.getY();
                if (!moved && Math.hypot(x - downX, y - downY) > slop) {
                    moved = true;
                    lpProgressActive = false;
                    mainHandler.removeCallbacks(longPressTask);
                    if (!touchMode) {
                        snapCursorIntoViewIfOffscreen();
                    } else if (!longPressed && sink.isControlEnabled()) {
                        // After a long press the finger only moves the pointer: a left drag would close the menu it opened.
                        touchDirectDragging = true;
                        sink.onMouseButton(0, true);
                    }
                }
                if (moved && sink.isControlEnabled()) {
                    if (!touchMode) {
                        float dx = x - lastX;
                        float dy = y - lastY;
                        lastX = x; lastY = y;
                        float speedDp = (float) Math.hypot(dx, dy) / Math.max(1f, dens);
                        float accel = (1.0f + Math.min(2.2f, speedDp * 0.11f)) * pointerGain;
                        float pxPerViewPx = (dstRect.width() > 1f) ? (remoteW / dstRect.width()) : 1.5f;
                        float scale = Math.max(0.45f, Math.min(2.4f, pxPerViewPx * 0.88f)) * accel;

                        curPxX = Math.max(0f, Math.min(remoteW - 1f, curPxX + dx * scale));
                        curPxY = Math.max(0f, Math.min(remoteH - 1f, curPxY + dy * scale));
                        autoFollowIfZoomed();
                        throttledCursorSend();
                        if (localCursorEnabled) {
                            lastLocalCursorMoveMs = SystemClock.uptimeMillis();
                            overlayView.removeCallbacks(hideLocalCursorTask);
                            overlayView.postDelayed(hideLocalCursorTask, LOCAL_CURSOR_TIMEOUT_MS);
                            overlayView.postInvalidateOnAnimation();
                        }
                        if (zoom > 1.05f && autoFollow) requestRender();
                    } else {
                        mapDirectPoint(x, y);
                        throttledCursorSend();
                    }
                }
            } else if (count == 2 && !threeFingerUsed) {
                float midX = (ev.getX(0) + ev.getX(1)) * 0.5f;
                float midY = (ev.getY(0) + ev.getY(1)) * 0.5f;
                float span = (float) Math.hypot(ev.getX(1) - ev.getX(0), ev.getY(1) - ev.getY(0));
                float dMidX = midX - prevMidX;
                float dMidY = midY - prevMidY;
                float dSpan = Math.abs(span - prevSpan);
                twoFingerTravel += (float) Math.hypot(dMidX, dMidY) + dSpan;

                if (!canvasLocked && twoFingerTravel > 6f * dens) {
                    float factor = (prevSpan > 20f * dens && span > 20f * dens) ? (span / prevSpan) : 1.0f;
                    if (Math.abs(factor - 1.0f) < 0.008f) factor = 1.0f;
                    float nextZoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, zoom * factor));
                    if (nextZoom <= 1.02f && factor < 1.0f) {
                        zoom = 1.0f;
                        panX = 0f;
                        panY = 0f;
                    } else {
                        float cx = getWidth() * 0.5f;
                        float cy = getHeight() * 0.5f;
                        float fx = midX - cx;
                        float fy = midY - cy;
                        float ratio = nextZoom / Math.max(0.01f, zoom);
                        panX = fx - (fx - panX) * ratio + dMidX;
                        panY = fy - (fy - panY) * ratio + dMidY;
                        zoom = nextZoom;
                    }
                    targetZoom = zoom;
                    targetPanX = panX;
                    targetPanY = panY;
                    sink.onZoomChanged(zoom);
                    requestRender();
                } else if (canvasLocked && sink.isControlEnabled() && Math.abs(dMidY) >= 12f * dens) {
                    sink.onMouseWheel(dMidY > 0 ? 120 : -120);
                }
                prevMidX = midX; prevMidY = midY; prevSpan = span;
            } else if (count >= 3 && sink.isControlEnabled()) {
                float y3 = (ev.getY(0) + ev.getY(1) + ev.getY(2)) / 3f;
                float dy = y3 - threeFingerY;
                threeFingerY = y3;
                scrollAccum += dy / (10f * dens);
                while (scrollAccum >= 1f) {
                    sink.onMouseWheel(120);
                    scrollAccum -= 1f;
                }
                while (scrollAccum <= -1f) {
                    sink.onMouseWheel(-120);
                    scrollAccum += 1f;
                }
            }
        } else if (action == MotionEvent.ACTION_POINTER_UP) {
            if (count == 2 && !threeFingerUsed && twoFingerTravel < 18f * dens
                    && sink.isControlEnabled()
                    && (System.currentTimeMillis() - twoFingerDownMs) < 280L) {
                haptic(HapticFeedbackConstants.KEYBOARD_TAP);
                sink.onMouseButton(1, true);
                sink.onMouseButton(1, false);
                triggerRipple();
            } else if (count == 3) {
                int lifted = ev.getActionIndex();
                int i0 = lifted == 0 ? 1 : 0;
                int i1 = lifted == 2 ? 1 : 2;
                prevMidX = (ev.getX(i0) + ev.getX(i1)) * 0.5f;
                prevMidY = (ev.getY(i0) + ev.getY(i1)) * 0.5f;
                prevSpan = (float) Math.hypot(ev.getX(i1) - ev.getX(i0), ev.getY(i1) - ev.getY(i0));
            }
        } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            lpProgressActive = false;
            mainHandler.removeCallbacks(longPressTask);
            if (doubleTapDragging) {
                doubleTapDragging = false;
                if (sink.isControlEnabled()) sink.onMouseButton(0, false);
            } else if (touchDirectDragging) {
                touchDirectDragging = false;
                if (sink.isControlEnabled()) sink.onMouseButton(0, false);
            } else if (action == MotionEvent.ACTION_UP && !moved && !longPressed && !multiTouchUsed
                    && sink.isControlEnabled()
                    && (System.currentTimeMillis() - downTimeMs) < 350L) {
                if (touchMode) mapDirectPoint(ev.getX(), ev.getY());
                sendCursorNow();
                haptic(HapticFeedbackConstants.KEYBOARD_TAP);
                sink.onMouseButton(0, true);
                sink.onMouseButton(0, false);
                lastTapUpMs = System.currentTimeMillis();
                triggerRipple();
            }
            requestRender();
        }
        return true;
    }

    private void mapDirectPoint(float vx, float vy) {
        if (dstRect.width() <= 0f || dstRect.height() <= 0f) return;
        float nx = Math.max(0f, Math.min(1f, (vx - dstRect.left) / dstRect.width()));
        float ny = Math.max(0f, Math.min(1f, (vy - dstRect.top) / dstRect.height()));
        curPxX = nx * (remoteW - 1f);
        curPxY = ny * (remoteH - 1f);
    }

    private void throttledCursorSend() {
        long now = System.currentTimeMillis();
        if (now - lastMoveSentMs >= 5L) {
            lastMoveSentMs = now;
            sendCursorNow();
        }
    }

    private void sendCursorNow() {
        int rx = Math.max(0, Math.min(remoteW - 1, Math.round(curPxX)));
        int ry = Math.max(0, Math.min(remoteH - 1, Math.round(curPxY)));
        sink.onMouseMove(rx, ry, remoteW, remoteH);
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (!imeOpen && w > h && zoom > 1.05f) {
            zoom = 1.0f; targetZoom = 1.0f; panX = 0f; panY = 0f; targetPanX = 0f; targetPanY = 0f;
            sink.onZoomChanged(1.0f);
        }
        requestRender();
    }

    @Override
    public void onSurfaceTextureAvailable(SurfaceTexture st, int width, int height) {
        boolean needKeyRequest = false;
        byte[] k = null;
        int kw = 0, kh = 0;
        boolean started = false;
        synchronized (lifecycleLock) {
            synchronized (codecLock) {
                videoSurface = new Surface(st);
                if (pendingKeyData != null && pendingKeyW > 0 && pendingKeyH > 0) {
                    k = pendingKeyData;
                    kw = pendingKeyW;
                    kh = pendingKeyH;
                    pendingKeyData = null;
                } else if (h264Mode && h264Codec == null) {
                    needKeyRequest = allowKeyReqLocked();
                }
            }
            if (k != null) {
                if (startCodec(kw, kh, k, 0, k.length)) {
                    synchronized (codecLock) { decWaitingKey = false; }
                    started = true;
                } else {
                    h264Mode = false;
                    sink.onH264FallbackRequested();
                }
            }
        }
        if (started) {
            needKeyRequest = feedCodec(k, 0, k.length, true);
        }
        if (needKeyRequest) sink.onRequestKeyframe();
        requestRender();
    }

    @Override
    public void onSurfaceTextureSizeChanged(SurfaceTexture st, int width, int height) {
        requestRender();
    }

    @Override
    public boolean onSurfaceTextureDestroyed(SurfaceTexture st) {
        synchronized (lifecycleLock) {
            releaseCodec();
            synchronized (codecLock) {
                if (videoSurface != null) {
                    videoSurface.release();
                    videoSurface = null;
                }
            }
        }
        return true;
    }

    @Override
    public void onSurfaceTextureUpdated(SurfaceTexture st) {}
}
