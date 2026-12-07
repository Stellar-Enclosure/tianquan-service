package top.egon.cola.platform.tianquan.jianshen.starter.field;

/** Field enforcement applied by the transport mapper and input binding guard. */
public enum FieldEnforcementMode {
    /** Apply read decisions to fields with a masking rule. Use regular request binding. */
    SENSITIVE_ONLY,
    /** Apply all declared read and write decisions and enforce strict request binding. */
    STRICT,
    /** Use regular response serialization and request binding. */
    OFF
}
