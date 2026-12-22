//! JNI-мост между Kotlin-слоем (`com.umiray.client.UmirayNative`) и единым `MobileRuntime`.

use crate::{global_init, global_invoke};
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;

fn return_jstring(env: &JNIEnv, value: &str) -> jstring {
    env.new_string(value)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_umiray_client_UmirayNative_init(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    rulesets_dir: JString,
) -> jstring {
    let data_dir_str: String = match env.get_string(&data_dir) {
        Ok(s) => s.into(),
        Err(e) => return return_jstring(&env, &format!(r#"{{"ok":false,"error":"data_dir: {e}"}}"#)),
    };
    let rulesets_dir_str: String = match env.get_string(&rulesets_dir) {
        Ok(s) => s.into(),
        Err(e) => {
            return return_jstring(
                &env,
                &format!(r#"{{"ok":false,"error":"rulesets_dir: {e}"}}"#),
            )
        }
    };
    let res = global_init(&data_dir_str, &rulesets_dir_str);
    return_jstring(&env, &res)
}

#[no_mangle]
pub extern "system" fn Java_com_umiray_client_UmirayNative_invoke(
    mut env: JNIEnv,
    _class: JClass,
    op: JString,
    args_json: JString,
) -> jstring {
    let op_str: String = match env.get_string(&op) {
        Ok(s) => s.into(),
        Err(e) => return return_jstring(&env, &format!(r#"{{"ok":false,"error":"op: {e}"}}"#)),
    };
    let args_str: String = match env.get_string(&args_json) {
        Ok(s) => s.into(),
        Err(e) => return return_jstring(&env, &format!(r#"{{"ok":false,"error":"args: {e}"}}"#)),
    };
    let res = global_invoke(&op_str, &args_str);
    return_jstring(&env, &res)
}
