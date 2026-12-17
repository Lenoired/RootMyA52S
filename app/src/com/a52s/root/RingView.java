package com.a52s.root;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.os.SystemClock;
import android.view.View;

/**
 * A small status ring: an arc that fills to a progress value, with an
 * optional indeterminate spin while work is in flight.
 *
 * States are drawn, not animated with property animators, so there is no
 * object churn and nothing to leak when the activity goes away.
 */
public class RingView extends View {

    public static final int IDLE = 0;
    public static final int BUSY = 1;
    public static final int DONE = 2;
    public static final int FAIL = 3;

    private final Paint track = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arc = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dot = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF box = new RectF();

    private int state = IDLE;
    private float progress;
    private long spinStart;

    public RingView(Context c) {
        super(c);
        track.setStyle(Paint.Style.STROKE);
        track.setStrokeWidth(dp(3));
        track.setColor(0x22FFFFFF);

        arc.setStyle(Paint.Style.STROKE);
        arc.setStrokeWidth(dp(3));
        arc.setStrokeCap(Paint.Cap.ROUND);
        arc.setColor(0xFF22D3EE);

        dot.setStyle(Paint.Style.FILL);
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    public void setState(int s) {
        state = s;
        if (s == BUSY) spinStart = SystemClock.elapsedRealtime();
        invalidate();
    }

    public void setProgress(float p) {
        progress = Math.max(0f, Math.min(1f, p));
        invalidate();
    }

    public void setAccent(int color) {
        arc.setColor(color);
        invalidate();
    }

    @Override
    protected void onDraw(Canvas c) {
        float pad = dp(6);
        float d = Math.min(getWidth(), getHeight()) - pad * 2;
        float cx = getWidth() / 2f, cy = getHeight() / 2f;
        box.set(cx - d / 2, cy - d / 2, cx + d / 2, cy + d / 2);

        c.drawArc(box, 0, 360, false, track);

        switch (state) {
            case BUSY: {
                float t = (SystemClock.elapsedRealtime() - spinStart) / 1000f;
                float sweep = 90f;
                float startAngle = (t * 220f) % 360f;
                c.drawArc(box, startAngle, sweep, false, arc);
                postInvalidateOnAnimation();
                break;
            }
            case DONE:
                arc.setColor(0xFF34D399);
                c.drawArc(box, -90, 360, false, arc);
                break;
            case FAIL:
                arc.setColor(0xFFF87171);
                c.drawArc(box, -90, 360, false, arc);
                break;
            default:
                if (progress > 0f) c.drawArc(box, -90, 360f * progress, false, arc);
                break;
        }

        // Centre dot: bright when settled, pulsing while busy.
        float r = dp(4);
        if (state == BUSY) {
            float t = (SystemClock.elapsedRealtime() % 1200) / 1200f;
            r = dp(3) + dp(2) * (float) Math.abs(Math.sin(t * Math.PI));
        }
        dot.setColor(arc.getColor());
        c.drawCircle(cx, cy, r, dot);
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        spinStart = SystemClock.elapsedRealtime();
    }
}
