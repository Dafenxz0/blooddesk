package com.blooddesk.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RadialGradient;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.OvershootInterpolator;

/**
 * CS:GO Buy-Menu inspired 6-wedge Radial Command Wheel for BloodDesk Android.
 * Combines classic CS:GO circular sector ergonomics with BloodDesk obsidian darkroom craft:
 * - Soft radial vignette backdrop + deep smoked-obsidian outer disc + double-bezel hairline rim
 * - Inner tick ring separating CS:GO 1..6 indices from crisp vector icons, labels, and micro-subtitles
 * - Smart central medallion hub showing the hovered action / flick confirmation ("Soltar" / "Atrás" / "Cerrar")
 * - Works seamlessly via Tap-to-Open -> Tap Slice OR Press-Hold-Drag-Release flick from the Blood Orb!
 */
public final class RadialMenuView extends View {
    public interface Listener {
        void onRadialAction(String actionId);
        void onRadialDismissed();
    }

    public static final class Slice {
        public final String id;
        public final String label;
        public final String sub;
        public final boolean active;
        public final boolean danger;

        public Slice(String id, String label, boolean active, boolean danger) {
            this(id, label, null, active, danger);
        }

        public Slice(String id, String label, String sub, boolean active, boolean danger) {
            this.id = id;
            this.label = label;
            this.sub = sub;
            this.active = active;
            this.danger = danger;
        }
    }

    private final Listener listener;
    private final Paint scrimPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shadowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint wheelBgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hoverWedgePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dangerHoverPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint activeWedgePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hoverArcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint activeArcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dividerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint innerRingPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint rimOuterPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint rimInnerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hubFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hubRimPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hubGlowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint iconPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint iconFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dropMainPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dropHiPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dotPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint subPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint numPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hubTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint hubSubPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pillBgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pillStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pillTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private final RectF outerOval = new RectF();
    private final RectF numRingOval = new RectF();
    private final RectF innerOval = new RectF();
    private final RectF tmpRect = new RectF();
    private final Path wedgePath = new Path();
    private final Path dropPath = new Path();
    private final OvershootInterpolator openInterp = new OvershootInterpolator(1.08f);

    private Slice[] slices = new Slice[6];
    private String wheelTitle = "";
    private String breadcrumbPrefix = "";
    private boolean isSubMenu = false;
    private boolean isFlicking = false;
    private int hoveredIdx = -1;
    private boolean hapticsEnabled = true;

    private float cx, cy, outerR, numRingR, innerR;
    private int lastGradW = 0, lastGradH = 0;

    public RadialMenuView(Context ctx, Listener listener) {
        super(ctx);
        this.listener = listener;
        setVisibility(GONE);

        float d = getResources().getDisplayMetrics().density;

        shadowPaint.setStyle(Paint.Style.FILL);
        shadowPaint.setColor(Color.argb(120, 0, 0, 0));

        wheelBgPaint.setStyle(Paint.Style.FILL);
        wheelBgPaint.setColor(Color.argb(238, 12, 13, 18));

        hoverWedgePaint.setStyle(Paint.Style.FILL);
        hoverWedgePaint.setColor(Color.argb(148, 217, 20, 58));

        dangerHoverPaint.setStyle(Paint.Style.FILL);
        dangerHoverPaint.setColor(Color.argb(165, 190, 22, 46));

        activeWedgePaint.setStyle(Paint.Style.FILL);
        activeWedgePaint.setColor(Color.argb(56, 217, 20, 58));

        hoverArcPaint.setStyle(Paint.Style.STROKE);
        hoverArcPaint.setStrokeWidth(3.6f * d);
        hoverArcPaint.setStrokeCap(Paint.Cap.BUTT);
        hoverArcPaint.setColor(Color.rgb(255, 62, 96));

        activeArcPaint.setStyle(Paint.Style.STROKE);
        activeArcPaint.setStrokeWidth(2.4f * d);
        activeArcPaint.setColor(Color.argb(190, 217, 20, 58));

        dividerPaint.setStyle(Paint.Style.STROKE);
        dividerPaint.setStrokeWidth(1.25f * d);
        dividerPaint.setColor(Color.argb(52, 255, 255, 255));

        innerRingPaint.setStyle(Paint.Style.STROKE);
        innerRingPaint.setStrokeWidth(0.9f * d);
        innerRingPaint.setColor(Color.argb(28, 255, 255, 255));

        rimOuterPaint.setStyle(Paint.Style.STROKE);
        rimOuterPaint.setStrokeWidth(1.9f * d);
        rimOuterPaint.setColor(Color.argb(82, 255, 255, 255));

        rimInnerPaint.setStyle(Paint.Style.STROKE);
        rimInnerPaint.setStrokeWidth(0.9f * d);
        rimInnerPaint.setColor(Color.argb(30, 255, 255, 255));

        hubFillPaint.setStyle(Paint.Style.FILL);
        hubFillPaint.setColor(Color.rgb(18, 19, 27));

        hubRimPaint.setStyle(Paint.Style.STROKE);
        hubRimPaint.setStrokeWidth(2.2f * d);
        hubRimPaint.setColor(Color.rgb(217, 20, 58));

        hubGlowPaint.setStyle(Paint.Style.STROKE);
        hubGlowPaint.setStrokeWidth(5.5f * d);
        hubGlowPaint.setColor(Color.argb(52, 217, 20, 58));

        iconPaint.setStyle(Paint.Style.STROKE);
        iconPaint.setStrokeWidth(1.85f * d);
        iconPaint.setStrokeCap(Paint.Cap.ROUND);
        iconPaint.setStrokeJoin(Paint.Join.ROUND);

        iconFillPaint.setStyle(Paint.Style.FILL);

        dropMainPaint.setStyle(Paint.Style.FILL);
        dropMainPaint.setColor(Color.rgb(225, 24, 62));

        dropHiPaint.setStyle(Paint.Style.FILL);
        dropHiPaint.setColor(Color.rgb(255, 118, 140));

        dotPaint.setStyle(Paint.Style.FILL);
        dotPaint.setColor(Color.rgb(255, 68, 102));

        labelPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD));
        labelPaint.setTextAlign(Paint.Align.CENTER);

        subPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL));
        subPaint.setTextAlign(Paint.Align.CENTER);

        numPaint.setTypeface(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD));
        numPaint.setTextAlign(Paint.Align.CENTER);

        hubTextPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD));
        hubTextPaint.setTextAlign(Paint.Align.CENTER);

        hubSubPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL));
        hubSubPaint.setTextAlign(Paint.Align.CENTER);

        pillBgPaint.setStyle(Paint.Style.FILL);
        pillBgPaint.setColor(Color.argb(215, 14, 15, 22));

        pillStrokePaint.setStyle(Paint.Style.STROKE);
        pillStrokePaint.setStrokeWidth(1.0f * d);
        pillStrokePaint.setColor(Color.argb(56, 255, 255, 255));

        pillTextPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD));
        pillTextPaint.setTextAlign(Paint.Align.CENTER);
        pillTextPaint.setColor(Color.argb(236, 244, 245, 248));
    }

    public void setHapticsEnabled(boolean enabled) {
        this.hapticsEnabled = enabled;
    }

    public void open(String title, Slice[] items, boolean subMenu) {
        open(title, items, subMenu, "");
    }

    public void open(String title, Slice[] items, boolean subMenu, String breadcrumb) {
        this.wheelTitle = title != null ? title : "";
        this.breadcrumbPrefix = breadcrumb != null ? breadcrumb : "";
        this.slices = items != null ? items : new Slice[0];
        this.isSubMenu = subMenu;
        this.isFlicking = false;
        this.hoveredIdx = -1;
        setVisibility(VISIBLE);
        animate().cancel();
        setAlpha(0f);
        setScaleX(0.89f);
        setScaleY(0.89f);
        animate()
                .alpha(1f)
                .scaleX(1f)
                .scaleY(1f)
                .setDuration(145L)
                .setInterpolator(openInterp)
                .start();
        invalidate();
    }

    public void close() {
        animate().cancel();
        hoveredIdx = -1;
        isFlicking = false;
        setVisibility(GONE);
    }

    public boolean isOpen() {
        return getVisibility() == VISIBLE;
    }

    /** External drag-tracking entry point so press-hold-flick from the Blood Orb seamlessly picks a slice. */
    public void trackScreenPoint(float x, float y) {
        isFlicking = true;
        updateGeometry();
        int idx = hitWedge(x, y);
        if (idx != hoveredIdx) {
            hoveredIdx = idx;
            if (idx >= 0 && hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
            invalidate();
        }
    }

    /** Completes a press-hold-flick gesture: triggers hovered slice if any, otherwise leaves wheel open for tap. */
    public boolean commitFlickPoint(float x, float y) {
        updateGeometry();
        int idx = hitWedge(x, y);
        hoveredIdx = -1;
        isFlicking = false;
        invalidate();
        if (idx >= 0 && idx < slices.length && slices[idx] != null) {
            if (hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            listener.onRadialAction(slices[idx].id);
            return true;
        }
        return false;
    }

    private void updateGeometry() {
        int w = getWidth(), h = getHeight();
        cx = w * 0.5f;
        cy = h * 0.5f;
        float minDim = Math.min(w, h);
        float d = getResources().getDisplayMetrics().density;
        outerR = Math.min(Math.min(minDim * 0.44f, Math.max(96f * d, (h - 76f * d) * 0.5f)), 178f * d);
        innerR = outerR * 0.29f;
        numRingR = innerR + (outerR - innerR) * 0.24f;
        outerOval.set(cx - outerR, cy - outerR, cx + outerR, cy + outerR);
        numRingOval.set(cx - numRingR, cy - numRingR, cx + numRingR, cy + numRingR);
        innerOval.set(cx - innerR, cy - innerR, cx + innerR, cy + innerR);

        if (w > 0 && h > 0 && (w != lastGradW || h != lastGradH)) {
            lastGradW = w;
            lastGradH = h;
            scrimPaint.setShader(new RadialGradient(
                    cx, cy, Math.max(w, h) * 0.72f,
                    new int[] { Color.argb(158, 5, 6, 10), Color.argb(204, 2, 2, 4) },
                    new float[] { 0.35f, 1.0f },
                    Shader.TileMode.CLAMP));
            wheelBgPaint.setShader(new RadialGradient(
                    cx, cy, outerR,
                    new int[] { Color.argb(244, 22, 24, 34), Color.argb(244, 11, 12, 17) },
                    new float[] { 0.18f, 1.0f },
                    Shader.TileMode.CLAMP));
            hubFillPaint.setShader(new LinearGradient(
                    cx, cy - innerR, cx, cy + innerR,
                    Color.rgb(28, 30, 42), Color.rgb(12, 13, 19),
                    Shader.TileMode.CLAMP));
        }
    }

    // Classic CS:GO 6-wedge layout: vertical dividers at -90 deg (top) and +90 deg (bottom).
    // 0 (1): top-left  | 1 (2): top-right | 2 (3): mid-right
    // 3 (4): bot-right | 4 (5): bot-left  | 5 (6): mid-left
    private static float wedgeStartDeg(int idx) {
        return -150f + idx * 60f;
    }

    private int hitWedge(float x, float y) {
        float dx = x - cx;
        float dy = y - cy;
        float dist = (float) Math.hypot(dx, dy);
        if (dist <= innerR || dist > outerR * 1.24f) return -1;
        double shifted = Math.toDegrees(Math.atan2(dy, dx)) + 150.0;
        while (shifted < 0.0) shifted += 360.0;
        while (shifted >= 360.0) shifted -= 360.0;
        int idx = (int) (shifted / 60.0);
        return (idx >= 0 && idx < slices.length) ? idx : -1;
    }

    @Override
    protected void onDraw(Canvas c) {
        if (getWidth() <= 0 || getHeight() <= 0) return;
        updateGeometry();
        float d = getResources().getDisplayMetrics().density;

        // 1. Darkroom vignette scrim & soft outer ring shadow
        c.drawRect(0, 0, getWidth(), getHeight(), scrimPaint);
        c.drawCircle(cx, cy, outerR + 7f * d, shadowPaint);

        // 2. Main circular obsidian plate
        c.drawCircle(cx, cy, outerR, wheelBgPaint);

        // 3. Sector fills & outer active/hover crimson arcs
        for (int i = 0; i < slices.length && i < 6; i++) {
            Slice s = slices[i];
            if (s == null) continue;
            float start = wedgeStartDeg(i);
            boolean isHov = (i == hoveredIdx);
            if (isHov || s.active) {
                wedgePath.reset();
                wedgePath.arcTo(outerOval, start, 60f, true);
                wedgePath.arcTo(innerOval, start + 60f, -60f, false);
                wedgePath.close();
                c.drawPath(wedgePath, isHov ? (s.danger ? dangerHoverPaint : hoverWedgePaint) : activeWedgePaint);
            }
            if (isHov) {
                c.drawArc(outerOval, start + 1.2f, 57.6f, false, hoverArcPaint);
            } else if (s.active) {
                c.drawArc(outerOval, start + 4f, 52f, false, activeArcPaint);
            }
        }

        // 4. Concentric CS:GO number-rail ring & crisp radial spokes
        c.drawCircle(cx, cy, numRingR, innerRingPaint);
        c.drawCircle(cx, cy, outerR - 5f * d, rimInnerPaint);
        for (int i = 0; i < 6; i++) {
            double rad = Math.toRadians(wedgeStartDeg(i));
            float cos = (float) Math.cos(rad), sin = (float) Math.sin(rad);
            c.drawLine(cx + cos * innerR, cy + sin * innerR, cx + cos * outerR, cy + sin * outerR, dividerPaint);
        }
        c.drawCircle(cx, cy, outerR, rimOuterPaint);

        // 5. Sector indices (1..6), crisp vector icon, bold label, optional subtitle, active dot
        float idxR = (innerR + numRingR) * 0.5f;
        float contentR = numRingR + (outerR - numRingR) * 0.52f;
        numPaint.setTextSize(10.0f * d);
        labelPaint.setTextSize(11.8f * d);
        subPaint.setTextSize(9.2f * d);
        float iconSz = Math.min(11.5f * d, outerR * 0.068f);

        for (int i = 0; i < slices.length && i < 6; i++) {
            Slice s = slices[i];
            if (s == null) continue;
            double midRad = Math.toRadians(wedgeStartDeg(i) + 30f);
            float cos = (float) Math.cos(midRad), sin = (float) Math.sin(midRad);
            boolean isHov = (i == hoveredIdx);

            // Inner CS:GO slot index (1..6)
            numPaint.setColor(isHov ? Color.WHITE : (s.active ? Color.rgb(255, 175, 190) : Color.argb(148, 196, 203, 218)));
            c.drawText(String.valueOf(i + 1), cx + cos * idxR, cy + sin * idxR + 3.4f * d, numPaint);

            float mx = cx + cos * contentR;
            float my = cy + sin * contentR;
            int fg = (s.danger && !isHov)
                    ? Color.rgb(255, 132, 152)
                    : ((isHov || s.active) ? Color.WHITE : Color.rgb(222, 226, 236));
            int subFg = isHov ? Color.argb(228, 255, 228, 234) : Color.argb(150, 182, 190, 206);

            boolean hasSub = s.sub != null && !s.sub.isEmpty();
            float iconY = hasSub ? (my - 14.5f * d) : (my - 9.0f * d);
            float lblY = hasSub ? (my + 5.5f * d) : (my + 11.0f * d);

            iconPaint.setColor(fg);
            iconFillPaint.setColor(fg);
            drawSliceIcon(c, s.id, mx, iconY, iconSz, d);

            labelPaint.setColor(fg);
            c.drawText(s.label, mx, lblY, labelPaint);
            if (hasSub) {
                subPaint.setColor(subFg);
                c.drawText(s.sub, mx, lblY + 11.5f * d, subPaint);
            }

            if (s.active) {
                float dotX = cx + cos * (outerR - 11.5f * d);
                float dotY = cy + sin * (outerR - 11.5f * d);
                dotPaint.setColor(isHov ? Color.WHITE : Color.rgb(255, 68, 102));
                c.drawCircle(dotX, dotY, 2.8f * d, dotPaint);
            }
        }

        // 6. Central medallion hub (contextual: hovered confirmation OR back OR BloodDesk drop)
        c.drawCircle(cx, cy, innerR + 1.5f * d, hubGlowPaint);
        c.drawCircle(cx, cy, innerR, hubFillPaint);
        hubRimPaint.setColor(hoveredIdx >= 0 ? Color.rgb(255, 62, 96) : Color.rgb(217, 20, 58));
        c.drawCircle(cx, cy, innerR, hubRimPaint);

        if (hoveredIdx >= 0 && hoveredIdx < slices.length && slices[hoveredIdx] != null) {
            Slice hs = slices[hoveredIdx];
            hubTextPaint.setTextSize(10.8f * d);
            hubTextPaint.setColor(Color.WHITE);
            c.drawText(hs.label, cx, cy - 1.5f * d, hubTextPaint);
            hubSubPaint.setTextSize(8.8f * d);
            hubSubPaint.setColor(Color.rgb(255, 178, 194));
            c.drawText(isFlicking ? I18n.t("Soltar", "Release") : ("#" + (hoveredIdx + 1)), cx, cy + 12.5f * d, hubSubPaint);
        } else if (isSubMenu) {
            iconPaint.setColor(Color.WHITE);
            float aw = innerR * 0.24f;
            c.drawLine(cx - aw, cy - 5.5f * d, cx + aw, cy - 5.5f * d, iconPaint);
            c.drawLine(cx - aw, cy - 5.5f * d, cx - aw * 0.35f, cy - 5.5f * d - aw * 0.65f, iconPaint);
            c.drawLine(cx - aw, cy - 5.5f * d, cx - aw * 0.35f, cy - 5.5f * d + aw * 0.65f, iconPaint);
            hubSubPaint.setTextSize(9.2f * d);
            hubSubPaint.setColor(Color.argb(190, 220, 226, 236));
            c.drawText(I18n.t("Atrás", "Back"), cx, cy + 13f * d, hubSubPaint);
        } else {
            float dr = innerR * 0.32f;
            float dy = cy - 6.5f * d;
            dropPath.reset();
            dropPath.moveTo(cx, dy - dr * 1.15f);
            dropPath.cubicTo(cx + dr * 1.05f, dy + dr * 0.15f, cx + dr * 0.92f, dy + dr * 1.02f, cx, dy + dr * 1.02f);
            dropPath.cubicTo(cx - dr * 0.92f, dy + dr * 1.02f, cx - dr * 1.05f, dy + dr * 0.15f, cx, dy - dr * 1.15f);
            dropPath.close();
            c.drawPath(dropPath, dropMainPaint);
            c.drawCircle(cx + dr * 0.22f, dy + dr * 0.12f, dr * 0.18f, dropHiPaint);
            hubSubPaint.setTextSize(9.0f * d);
            hubSubPaint.setColor(Color.argb(170, 204, 210, 224));
            c.drawText(I18n.t("Cerrar", "Close"), cx, cy + 18.5f * d, hubSubPaint);
        }

        // 7. Top breadcrumb pill & bottom micro-hint pill
        String header = (!breadcrumbPrefix.isEmpty() && !wheelTitle.isEmpty())
                ? (breadcrumbPrefix + "  ›  " + wheelTitle)
                : wheelTitle;
        if (!header.isEmpty()) {
            pillTextPaint.setTextSize(11.8f * d);
            float tw = pillTextPaint.measureText(header);
            float pw = tw + 26f * d, ph = 26f * d;
            float py = cy - outerR - 36f * d;
            if (py < 6f * d) py = 6f * d;
            tmpRect.set(cx - pw * 0.5f, py, cx + pw * 0.5f, py + ph);
            c.drawRoundRect(tmpRect, ph * 0.5f, ph * 0.5f, pillBgPaint);
            c.drawRoundRect(tmpRect, ph * 0.5f, ph * 0.5f, pillStrokePaint);
            c.drawText(header, cx, py + ph * 0.67f, pillTextPaint);
        }

        String hint = isSubMenu
                ? I18n.t("Centro para volver · Fuera para cerrar", "Center to go back · Outside to close")
                : I18n.t("Mantén el orbe y desliza · Toca fuera para cerrar", "Hold orb & flick · Tap outside to close");
        float hy = cy + outerR + 18f * d;
        if (hy + 14f * d < getHeight()) {
            hubSubPaint.setTextSize(10.0f * d);
            hubSubPaint.setColor(Color.argb(178, 206, 212, 224));
            c.drawText(hint, cx, hy, hubSubPaint);
        }
    }

    /** Crisp minimal vector icons rendered directly on Canvas (zero bitmap overhead). */
    private void drawSliceIcon(Canvas c, String id, float x, float y, float r, float d) {
        if ("KEYB".equals(id)) {
            tmpRect.set(x - r, y - r * 0.68f, x + r, y + r * 0.68f);
            c.drawRoundRect(tmpRect, 2.2f * d, 2.2f * d, iconPaint);
            for (int col = -1; col <= 1; col++) {
                c.drawCircle(x + col * r * 0.48f, y - r * 0.22f, 1.0f * d, iconFillPaint);
            }
            c.drawLine(x - r * 0.48f, y + r * 0.28f, x + r * 0.48f, y + r * 0.28f, iconPaint);
        } else if ("SUB_KEYS".equals(id)) {
            tmpRect.set(x - r * 0.9f, y - r * 0.66f, x + r * 0.9f, y + r * 0.66f);
            c.drawRoundRect(tmpRect, 2.5f * d, 2.5f * d, iconPaint);
            c.drawLine(x - r * 0.45f, y, x + r * 0.45f, y, iconPaint);
            c.drawLine(x, y - r * 0.36f, x, y + r * 0.36f, iconPaint);
        } else if ("GAME".equals(id)) {
            tmpRect.set(x - r, y - r * 0.56f, x + r, y + r * 0.56f);
            c.drawRoundRect(tmpRect, r * 0.45f, r * 0.45f, iconPaint);
            c.drawLine(x - r * 0.58f, y, x - r * 0.26f, y, iconPaint);
            c.drawLine(x - r * 0.42f, y - r * 0.16f, x - r * 0.42f, y + r * 0.16f, iconPaint);
            c.drawCircle(x + r * 0.44f, y - r * 0.08f, 1.3f * d, iconFillPaint);
            c.drawCircle(x + r * 0.26f, y + r * 0.16f, 1.3f * d, iconFillPaint);
        } else if ("RCLICK".equals(id)) {
            tmpRect.set(x - r * 0.62f, y - r * 0.88f, x + r * 0.62f, y + r * 0.88f);
            c.drawRoundRect(tmpRect, r * 0.58f, r * 0.58f, iconPaint);
            c.drawLine(x - r * 0.60f, y - r * 0.12f, x + r * 0.60f, y - r * 0.12f, iconPaint);
            c.drawLine(x, y - r * 0.86f, x, y - r * 0.12f, iconPaint);
            c.drawCircle(x + r * 0.28f, y - r * 0.44f, 1.8f * d, iconFillPaint);
        } else if ("SUB_VIEW".equals(id)) {
            tmpRect.set(x - r, y - r * 0.68f, x + r, y + r * 0.58f);
            c.drawRoundRect(tmpRect, 2.2f * d, 2.2f * d, iconPaint);
            c.drawLine(x - r * 0.38f, y + r * 0.86f, x + r * 0.38f, y + r * 0.86f, iconPaint);
            c.drawLine(x, y + r * 0.58f, x, y + r * 0.86f, iconPaint);
        } else if ("SUB_MORE".equals(id)) {
            c.drawCircle(x - r * 0.56f, y, 1.9f * d, iconFillPaint);
            c.drawCircle(x, y, 1.9f * d, iconFillPaint);
            c.drawCircle(x + r * 0.56f, y, 1.9f * d, iconFillPaint);
        } else if ("Q_4G".equals(id)) {
            dropPath.reset();
            dropPath.moveTo(x + r * 0.15f, y - r * 0.88f);
            dropPath.lineTo(x - r * 0.50f, y + r * 0.08f);
            dropPath.lineTo(x + r * 0.08f, y + r * 0.08f);
            dropPath.lineTo(x - r * 0.15f, y + r * 0.88f);
            dropPath.lineTo(x + r * 0.50f, y - r * 0.08f);
            dropPath.lineTo(x - r * 0.08f, y - r * 0.08f);
            dropPath.close();
            c.drawPath(dropPath, iconPaint);
        } else if ("Q_HD".equals(id)) {
            tmpRect.set(x - r * 0.82f, y - r * 0.62f, x + r * 0.82f, y + r * 0.62f);
            c.drawRoundRect(tmpRect, 2.4f * d, 2.4f * d, iconPaint);
            c.drawCircle(x, y, r * 0.22f, iconFillPaint);
        } else if ("Q_RAW".equals(id)) {
            float g = r * 0.42f;
            c.drawRect(x - g * 1.4f, y - g * 1.4f, x - g * 0.2f, y - g * 0.2f, iconPaint);
            c.drawRect(x + g * 0.2f, y - g * 1.4f, x + g * 1.4f, y - g * 0.2f, iconPaint);
            c.drawRect(x - g * 1.4f, y + g * 0.2f, x - g * 0.2f, y + g * 1.4f, iconPaint);
            c.drawRect(x + g * 0.2f, y + g * 0.2f, x + g * 1.4f, y + g * 1.4f, iconFillPaint);
        } else if ("DISCONNECT".equals(id)) {
            tmpRect.set(x - r * 0.68f, y - r * 0.68f, x + r * 0.68f, y + r * 0.68f);
            c.drawArc(tmpRect, -55f, 290f, false, iconPaint);
            c.drawLine(x, y - r * 0.88f, x, y - r * 0.12f, iconPaint);
        } else if ("TOGGLE_AUDIO".equals(id)) {
            c.drawRect(x - r * 0.72f, y - r * 0.30f, x - r * 0.32f, y + r * 0.30f, iconPaint);
            c.drawLine(x - r * 0.32f, y - r * 0.30f, x + r * 0.16f, y - r * 0.68f, iconPaint);
            c.drawLine(x - r * 0.32f, y + r * 0.30f, x + r * 0.16f, y + r * 0.68f, iconPaint);
            c.drawLine(x + r * 0.16f, y - r * 0.68f, x + r * 0.16f, y + r * 0.68f, iconPaint);
            tmpRect.set(x + r * 0.18f, y - r * 0.44f, x + r * 0.68f, y + r * 0.44f);
            c.drawArc(tmpRect, -55f, 110f, false, iconPaint);
        } else if ("ROTATE".equals(id)) {
            tmpRect.set(x - r * 0.70f, y - r * 0.70f, x + r * 0.70f, y + r * 0.70f);
            c.drawArc(tmpRect, -40f, 260f, false, iconPaint);
            c.drawLine(x + r * 0.54f, y - r * 0.44f, x + r * 0.78f, y - r * 0.10f, iconPaint);
            c.drawLine(x + r * 0.54f, y - r * 0.44f, x + r * 0.18f, y - r * 0.36f, iconPaint);
        } else if ("SEND_FILE".equals(id)) {
            // Upward upload arrow out of a crisp horizontal tray
            c.drawLine(x, y + r * 0.32f, x, y - r * 0.78f, iconPaint);
            c.drawLine(x, y - r * 0.78f, x - r * 0.44f, y - r * 0.34f, iconPaint);
            c.drawLine(x, y - r * 0.78f, x + r * 0.44f, y - r * 0.34f, iconPaint);
            c.drawLine(x - r * 0.78f, y + r * 0.28f, x - r * 0.78f, y + r * 0.72f, iconPaint);
            c.drawLine(x - r * 0.78f, y + r * 0.72f, x + r * 0.78f, y + r * 0.72f, iconPaint);
            c.drawLine(x + r * 0.78f, y + r * 0.72f, x + r * 0.78f, y + r * 0.28f, iconPaint);
        } else {
            // Crisp keycap / action outline for shortcuts, fit/fill, clipboard, monitors, FPS
            tmpRect.set(x - r * 0.72f, y - r * 0.52f, x + r * 0.72f, y + r * 0.52f);
            c.drawRoundRect(tmpRect, 2.2f * d, 2.2f * d, iconPaint);
            c.drawLine(x - r * 0.32f, y, x + r * 0.32f, y, iconPaint);
        }
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (!isOpen()) return false;
        int action = ev.getActionMasked();
        float x = ev.getX(), y = ev.getY();
        updateGeometry();

        if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_MOVE) {
            isFlicking = (action == MotionEvent.ACTION_MOVE);
            int idx = hitWedge(x, y);
            if (idx != hoveredIdx) {
                hoveredIdx = idx;
                if (idx >= 0 && hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
                invalidate();
            }
            return true;
        }
        if (action == MotionEvent.ACTION_UP) {
            float dist = (float) Math.hypot(x - cx, y - cy);
            int idx = hitWedge(x, y);
            hoveredIdx = -1;
            isFlicking = false;
            invalidate();
            if (dist <= innerR) {
                if (hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                if (isSubMenu) listener.onRadialAction("BACK");
                else listener.onRadialDismissed();
            } else if (idx >= 0 && idx < slices.length && slices[idx] != null) {
                if (hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                listener.onRadialAction(slices[idx].id);
            } else {
                listener.onRadialDismissed();
            }
            return true;
        }
        if (action == MotionEvent.ACTION_CANCEL) {
            hoveredIdx = -1;
            isFlicking = false;
            invalidate();
            return true;
        }
        return true;
    }
}
