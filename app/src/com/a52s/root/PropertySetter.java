package com.a52s.root;

import java.lang.reflect.Method;

/**
 * Thin wrapper over the staged propset binary plus reflective property reads.
 *
 * Writing must go through the property socket: the app domain has no
 * property_socket SELinux access until the chain clears SELinux, which the
 * probe does before this is ever called.
 *
 * Reading uses android.os.SystemProperties via reflection because it is a
 * hidden API and therefore absent from the public SDK stub jar.
 */
final class PropertySetter {

    private static String propsetPath;
    private static Method getMethod;

    private PropertySetter() {
    }

    static void setPath(String path) {
        propsetPath = path;
    }

    static String get(String key) {
        try {
            if (getMethod == null) {
                Class<?> c = Class.forName("android.os.SystemProperties");
                getMethod = c.getMethod("get", String.class, String.class);
            }
            Object v = getMethod.invoke(null, key, "");
            return v == null ? "" : v.toString();
        } catch (Throwable t) {
            return "";
        }
    }

    static boolean set(String key, String value) {
        if (propsetPath == null) return false;
        try {
            Process p = new ProcessBuilder(propsetPath, key, value)
                    .redirectErrorStream(true)
                    .start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }
}
