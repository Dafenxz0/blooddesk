package com.blooddesk.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.SystemClock;
import android.util.SparseIntArray;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;

/**
 * Translucent multi-touch Gaming Overlay for World of Warcraft / FPS games on BloodDesk Android v1.0.0.
 * - Bottom-left: Holdable W/A/S/D keys (sends real hardware scancode KEY_DOWN while held, KEY_UP on lift!) + Shift + Tab
 * - Bottom-right: Holdable Space (Jump), L/R mouse hold buttons (hold R + drag screen to rotate WoW camera!), and 1-4 hotkeys
 * - Completely transparent outside buttons (returns false from onTouchEvent so camera swipes work effortlessly!)
 */
public final class GamePadOverlayView extends View {
    public interface Listener {
        void onGameKey(int vk, boolean down);
        void onGameMouseButton(int button, boolean down);
    }

    private static final class PadBtn {
        final String label;
        final int code;       // VK code or mouse button (0=L, 1=R)
        final boolean isMouse;
        final RectF rect = new RectF();
        int pressCount = 0;

        PadBtn(String label, int code, boolean isMouse) {
            this.label = label;
            this.code = code;
            this.isMouse = isMouse;
        }
    }

    private final Listener listener;
    private final PadBtn[] buttons;
    private final SparseIntArray pointerToBtn = new SparseIntArray();
    private View passThroughTarget;
    private boolean forwardingToTarget = false;
    private long fwdDownTime = 0L;
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pressFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint borderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pressBorderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean hapticsEnabled = true;

    public GamePadOverlayView(Context ctx, Listener listener) {
        super(ctx);
        this.listener = listener;
        setVisibility(GONE);

        buttons = new PadBtn[] {
            // Left thumb: WASD + Shift + Tab
            new PadBtn("W", 0x57, false),     // 0
            new PadBtn("A", 0x41, false),     // 1
            new PadBtn("S", 0x53, false),     // 2
            new PadBtn("D", 0x44, false),     // 3
            new PadBtn("Shift", 0x10, false), // 4
            new PadBtn("Tab", 0x09, false),   // 5
            // Right thumb: 1-4 hotkeys + L/R mouse hold + Space
            new PadBtn("1", 0x31, false),     // 6
            new PadBtn("2", 0x32, false),     // 7
            new PadBtn("3", 0x33, false),     // 8
            new PadBtn("4", 0x34, false),     // 9
            new PadBtn("L", 0, true),         // 10 (Left hold)
            new PadBtn("R", 1, true),         // 11 (Right hold for WoW camera!)
            new PadBtn("Space", 0x20, false)  // 12
        };

        float d = getResources().getDisplayMetrics().density;
        fillPaint.setStyle(Paint.Style.FILL);
        fillPaint.setColor(Color.argb(122, 12, 13, 19));

        pressFillPaint.setStyle(Paint.Style.FILL);
        pressFillPaint.setColor(Color.argb(196, 217, 20, 58));

        borderPaint.setStyle(Paint.Style.STROKE);
        borderPaint.setStrokeWidth(1.25f * d);
        borderPaint.setColor(Color.argb(88, 255, 255, 255));

        pressBorderPaint.setStyle(Paint.Style.STROKE);
        pressBorderPaint.setStrokeWidth(1.8f * d);
        pressBorderPaint.setColor(Color.rgb(255, 92, 120));

        textPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD));
        textPaint.setTextAlign(Paint.Align.CENTER);
        textPaint.setColor(Color.argb(232, 245, 246, 248));
    }

    public void setPassThroughTarget(View target) {
        this.passThroughTarget = target;
    }

    public void setHapticsEnabled(boolean enabled) {
        this.hapticsEnabled = enabled;
    }

    public void releaseAll() {
        pointerToBtn.clear();
        if (forwardingToTarget && passThroughTarget != null) {
            long now = SystemClock.uptimeMillis();
            MotionEvent cancel = MotionEvent.obtain(fwdDownTime, now, MotionEvent.ACTION_CANCEL, 0f, 0f, 0);
            passThroughTarget.dispatchTouchEvent(cancel);
            cancel.recycle();
        }
        forwardingToTarget = false;
        for (PadBtn b : buttons) {
            if (b.pressCount > 0) {
                b.pressCount = 0;
                emit(b, false);
            }
        }
        invalidate();
    }

    @Override
    protected void onLayout(boolean changed, int l, int t, int r, int b) {
        super.onLayout(changed, l, t, r, b);
        layoutButtons(r - l, b - t);
    }

    private void layoutButtons(int w, int h) {
        if (w <= 0 || h <= 0) return;
        float d = getResources().getDisplayMetrics().density;
        float ks = Math.min(54f * d, Math.min(w * 0.13f, h * 0.16f));
        float gap = 6f * d;
        float padX = 14f * d;
        float padBot = 16f * d;

        // Bottom-left WASD cluster
        float baseLeft = padX;
        float rowBotY = h - padBot - ks;
        float rowTopY = rowBotY - gap - ks;

        buttons[1].rect.set(baseLeft, rowBotY, baseLeft + ks, rowBotY + ks);                       // A
        buttons[2].rect.set(baseLeft + ks + gap, rowBotY, baseLeft + ks * 2 + gap, rowBotY + ks);  // S
        buttons[3].rect.set(baseLeft + (ks + gap) * 2, rowBotY, baseLeft + ks * 3 + gap * 2, rowBotY + ks); // D
        buttons[0].rect.set(baseLeft + ks + gap, rowTopY, baseLeft + ks * 2 + gap, rowTopY + ks);  // W

        float utilH = ks * 0.72f;
        buttons[5].rect.set(baseLeft, rowTopY + (ks - utilH), baseLeft + ks, rowTopY + ks); // Tab
        buttons[4].rect.set(baseLeft + (ks + gap) * 2, rowTopY + (ks - utilH), baseLeft + ks * 3 + gap * 2, rowTopY + ks); // Shift

        // Bottom-right Space + L/R + 1-4 cluster
        float rightEdge = w - padX;
        float spW = ks * 1.9f;
        buttons[12].rect.set(rightEdge - spW, rowBotY, rightEdge, rowBotY + ks); // Space

        float mrW = ks * 0.92f;
        buttons[11].rect.set(rightEdge - mrW, rowTopY, rightEdge, rowTopY + ks); // R (Right hold)
        buttons[10].rect.set(rightEdge - mrW * 2 - gap, rowTopY, rightEdge - mrW - gap, rowTopY + ks); // L

        // Compact 1-4 skill bar above L/R
        float skS = Math.min(38f * d, ks * 0.72f);
        float skY = rowTopY - gap - skS;
        for (int i = 0; i < 4; i++) {
            float x1 = rightEdge - (3 - i) * (skS + gap);
            buttons[6 + i].rect.set(x1 - skS, skY, x1, skY + skS);
        }
    }

    @Override
    protected void onDraw(Canvas c) {
        if (getVisibility() != VISIBLE) return;
        float d = getResources().getDisplayMetrics().density;
        float rad = 12f * d;
        for (PadBtn b : buttons) {
            boolean down = b.pressCount > 0;
            c.drawRoundRect(b.rect, rad, rad, down ? pressFillPaint : fillPaint);
            c.drawRoundRect(b.rect, rad, rad, down ? pressBorderPaint : borderPaint);
            textPaint.setTextSize((b.label.length() > 1 ? 11.5f : 15f) * d);
            float ty = b.rect.centerY() - ((textPaint.descent() + textPaint.ascent()) * 0.5f);
            c.drawText(b.label, b.rect.centerX(), ty, textPaint);
        }
    }

    private int hitButton(float x, float y) {
        float pad = 4f * getResources().getDisplayMetrics().density;
        for (int i = 0; i < buttons.length; i++) {
            RectF r = buttons[i].rect;
            if (x >= r.left - pad && x <= r.right + pad && y >= r.top - pad && y <= r.bottom + pad) {
                return i;
            }
        }
        return -1;
    }

    private void emit(PadBtn b, boolean down) {
        if (b.isMouse) listener.onGameMouseButton(b.code, down);
        else listener.onGameKey(b.code, down);
    }

    private void forwardUnclaimed(MotionEvent ev, int action, int actionIdx) {
        if (passThroughTarget == null) return;
        int total = ev.getPointerCount();
        int unclaimed = 0;
        int mappedIdx = -1;
        for (int p = 0; p < total; p++) {
            if (pointerToBtn.get(ev.getPointerId(p), -1) < 0) {
                if (p == actionIdx) mappedIdx = unclaimed;
                unclaimed++;
            }
        }
        if (unclaimed == 0) {
            if (action == MotionEvent.ACTION_CANCEL && forwardingToTarget) {
                MotionEvent cancel = MotionEvent.obtain(fwdDownTime, ev.getEventTime(), MotionEvent.ACTION_CANCEL, 0f, 0f, 0);
                passThroughTarget.dispatchTouchEvent(cancel);
                cancel.recycle();
                forwardingToTarget = false;
            }
            return;
        }
        int mappedAction;
        if (action == MotionEvent.ACTION_POINTER_DOWN) {
            if (unclaimed == 1) {
                mappedAction = MotionEvent.ACTION_DOWN;
                fwdDownTime = ev.getEventTime();
                forwardingToTarget = true;
            } else {
                mappedAction = MotionEvent.ACTION_POINTER_DOWN | (Math.max(0, mappedIdx) << MotionEvent.ACTION_POINTER_INDEX_SHIFT);
            }
        } else if (action == MotionEvent.ACTION_POINTER_UP || action == MotionEvent.ACTION_UP) {
            if (!forwardingToTarget) return;
            if (unclaimed == 1) {
                mappedAction = MotionEvent.ACTION_UP;
                forwardingToTarget = false;
            } else {
                mappedAction = MotionEvent.ACTION_POINTER_UP | (Math.max(0, mappedIdx) << MotionEvent.ACTION_POINTER_INDEX_SHIFT);
            }
        } else if (action == MotionEvent.ACTION_MOVE) {
            if (!forwardingToTarget) return;
            mappedAction = MotionEvent.ACTION_MOVE;
        } else if (action == MotionEvent.ACTION_CANCEL) {
            if (!forwardingToTarget) return;
            mappedAction = MotionEvent.ACTION_CANCEL;
            forwardingToTarget = false;
        } else {
            return;
        }
        MotionEvent.PointerProperties[] props = new MotionEvent.PointerProperties[unclaimed];
        MotionEvent.PointerCoords[] coords = new MotionEvent.PointerCoords[unclaimed];
        float dx = getLeft() - passThroughTarget.getLeft();
        float dy = getTop() - passThroughTarget.getTop();
        int k = 0;
        for (int p = 0; p < total; p++) {
            if (pointerToBtn.get(ev.getPointerId(p), -1) < 0) {
                props[k] = new MotionEvent.PointerProperties();
                coords[k] = new MotionEvent.PointerCoords();
                ev.getPointerProperties(p, props[k]);
                ev.getPointerCoords(p, coords[k]);
                coords[k].x += dx;
                coords[k].y += dy;
                k++;
            }
        }
        MotionEvent fwd = MotionEvent.obtain(
                fwdDownTime, ev.getEventTime(), mappedAction, unclaimed, props, coords,
                ev.getMetaState(), ev.getButtonState(), ev.getXPrecision(), ev.getYPrecision(),
                ev.getDeviceId(), ev.getEdgeFlags(), ev.getSource(), ev.getFlags());
        passThroughTarget.dispatchTouchEvent(fwd);
        fwd.recycle();
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (getVisibility() != VISIBLE) return false;
        int action = ev.getActionMasked();
        int idx = ev.getActionIndex();
        int pid = ev.getPointerId(idx);

        if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_POINTER_DOWN) {
            int bi = hitButton(ev.getX(idx), ev.getY(idx));
            if (bi < 0) {
                if (action == MotionEvent.ACTION_POINTER_DOWN && passThroughTarget != null) {
                    forwardUnclaimed(ev, action, idx);
                    return true;
                }
                return pointerToBtn.size() > 0 || forwardingToTarget;
            }
            pointerToBtn.put(pid, bi);
            PadBtn b = buttons[bi];
            if (b.pressCount == 0) {
                emit(b, true);
                if (hapticsEnabled) performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            }
            b.pressCount++;
            invalidate();
            return true;
        }
        if (action == MotionEvent.ACTION_MOVE) {
            if (pointerToBtn.size() == 0 && !forwardingToTarget) return false;
            // Allow smooth thumb sliding across WASD diamond!
            boolean changed = false;
            for (int p = 0; p < ev.getPointerCount(); p++) {
                int id = ev.getPointerId(p);
                int oldBi = pointerToBtn.get(id, -1);
                if (oldBi < 0) continue;
                int newBi = hitButton(ev.getX(p), ev.getY(p));
                if (newBi != oldBi && oldBi <= 3 && newBi >= 0 && newBi <= 3) {
                    PadBtn oldB = buttons[oldBi];
                    oldB.pressCount = Math.max(0, oldB.pressCount - 1);
                    if (oldB.pressCount == 0) emit(oldB, false);
                    PadBtn newB = buttons[newBi];
                    if (newB.pressCount == 0) emit(newB, true);
                    newB.pressCount++;
                    pointerToBtn.put(id, newBi);
                    changed = true;
                }
            }
            if (changed) invalidate();
            if (forwardingToTarget) forwardUnclaimed(ev, action, idx);
            return true;
        }
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_POINTER_UP) {
            int bi = pointerToBtn.get(pid, -1);
            if (bi >= 0) {
                pointerToBtn.delete(pid);
                PadBtn b = buttons[bi];
                b.pressCount = Math.max(0, b.pressCount - 1);
                if (b.pressCount == 0) emit(b, false);
                invalidate();
                return true;
            }
            if (forwardingToTarget) {
                forwardUnclaimed(ev, action, idx);
                return true;
            }
            return pointerToBtn.size() > 0;
        }
        if (action == MotionEvent.ACTION_CANCEL) {
            forwardUnclaimed(ev, action, idx);
            releaseAll();
            return true;
        }
        return pointerToBtn.size() > 0 || forwardingToTarget;
    }
}
