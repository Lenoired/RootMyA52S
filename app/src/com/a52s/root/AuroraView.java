package com.a52s.root;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Shader;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.View;

/**
 * Ambient background: a slow vertical gradient wash plus two drifting radial
 * glows.  Drawn entirely in code so the APK carries no bitmaps.
 *
 * Kept deliberately cheap: two radial gradients and one linear gradient per
 * frame, no allocations in onDraw.
 */
public class AuroraView extends View {

    private final Paint bg = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint glow = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF rect = new RectF();
    private int w, h;
    private long start;

    public AuroraView(Context c, AttributeSet a) {
        super(c, a);
        start = SystemClock.elapsedRealtime();
        setLayerType(LAYER_TYPE_HARDWARE, null);
    }

    @Override
    protected void onSizeChanged(int nw, int nh, int ow, int oh) {
        w = nw;
        h = nh;
        bg.setShader(new LinearGradient(0, 0, 0, nh,
                0xFF0A0E14, 0xFF05070A, Shader.TileMode.CLAMP));
        rect.set(0, 0, nw, nh);
    }

    @Override
    protected void onDraw(Canvas c) {
        super.onDraw(c);
        c.drawRect(rect, bg);

        // Slow drift: 24s and 31s periods so they never resync visually.
        float t = (SystemClock.elapsedRealtime() - start) / 1000f;
        float a1 = (float) Math.sin(t / 24.0 * Math.PI * 2) * 0.5f + 0.5f;
        float a2 = (float) Math.cos(t / 31.0 * Math.PI * 2) * 0.5f + 0.5f;

        drawGlow(c, w * (0.22f + 0.10f * a1), h * (0.16f + 0.05f * a2),
                 w * 0.85f, 0x3322D3EE);
        drawGlow(c, w * (0.85f - 0.12f * a2), h * (0.72f - 0.06f * a1),
                 w * 0.95f, 0x2E7C3AED);

        // Keep animating while visible.
        if (isShown()) postInvalidateOnAnimation();
    }

    private void drawGlow(Canvas c, float cx, float cy, float radius, int color) {
        int inner = color;
        int outer = (color & 0x00FFFFFF);
        glow.setShader(new android.graphics.RadialGradient(
                cx, cy, radius, inner, outer, Shader.TileMode.CLAMP));
        c.drawCircle(cx, cy, radius, glow);
    }

    /** Dim, slow breathing used behind the header. */
    public void setIntensity(float f) {
        setAlpha(Math.max(0.25f, Math.min(1f, f)));
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        start = SystemClock.elapsedRealtime();
    }

    static int alpha(int color, float f) {
        return Color.argb((int) (Color.alpha(color) * f),
                Color.red(color), Color.green(color), Color.blue(color));
    }
}
