package meow.nyx.flygisk.validation;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public final class Module implements IXposedHookLoadPackage {
    @Override public void handleLoadPackage(XC_LoadPackage.LoadPackageParam param) {
        if (!"meow.nyx.flygisk.target".equals(param.packageName)) return;
        XposedHelpers.findAndHookMethod("meow.nyx.flygisk.validation.Probe", param.classLoader,
            "value", new XC_MethodReplacement() {
                @Override protected Object replaceHookedMethod(MethodHookParam param) {
                    return "hooked-by-vector";
                }
            });
    }
}
