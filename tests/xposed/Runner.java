package meow.nyx.flygisk.validation;

import android.app.Instrumentation;
import android.os.Bundle;

public final class Runner extends Instrumentation {
    @Override public void onCreate(Bundle arguments) { start(); }
    @Override public void onStart() {
        Bundle result = new Bundle();
        String actual;
        try {
            actual = (String) Probe.class.getDeclaredMethod("value").invoke(null);
        } catch (ReflectiveOperationException error) {
            result.putString("flygisk_hook_error", error.toString());
            finish(1, result);
            return;
        }
        result.putString("flygisk_hook_result", actual);
        finish("hooked-by-vector".equals(actual) ? -1 : 1, result);
    }
}
