package meow.nyx.flygisk.validation;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

public final class Entry extends Activity {
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        try {
            Log.i("FLYGISK_XPOSED", String.valueOf(Probe.class.getDeclaredMethod("value").invoke(null)));
        } catch (ReflectiveOperationException error) {
            Log.e("FLYGISK_XPOSED", "method invocation failed", error);
        }
        finish();
    }
}
