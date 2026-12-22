//! 本机密钥材料保护。
//!
//! Windows 上使用 **DPAPI**（`CryptProtectData`，绑定当前用户），设备私钥与企业 KEK
//! 只以 DPAPI 密文落盘，绝不以明文写入普通配置文件。
//! 非 Windows 平台（仅开发/CI 交叉检查）退化为带明显标记的本地封装，并在状态中标注。

use crate::error::{ClientError, Result};

/// 保护后的数据是否由操作系统密钥保护（UI 需要如实展示）。
pub const OS_PROTECTED: bool = cfg!(windows);

pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
    imp::protect(data).map_err(ClientError::Key)
}

pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    imp::unprotect(data).map_err(ClientError::Key)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h: *mut c_void) -> *mut c_void;
    }

    /// 禁止弹出任何 UI（服务/后台运行必需）
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x0000_0001;

    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Err("待保护数据为空".into());
        }
        let in_blob = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI 加密失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() };
        unsafe {
            LocalFree(out.pb_data as *mut c_void);
        }
        Ok(bytes)
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        if data.is_empty() {
            return Err("待解密数据为空".into());
        }
        let in_blob = DataBlob {
            cb_data: data.len() as u32,
            pb_data: data.as_ptr() as *mut u8,
        };
        let mut out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI 解密失败（可能不是同一 Windows 用户）: {}",
                std::io::Error::last_os_error()
            ));
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec() };
        unsafe {
            LocalFree(out.pb_data as *mut c_void);
        }
        Ok(bytes)
    }
}

#[cfg(not(windows))]
mod imp {
    /// 非 Windows 仅用于交叉编译检查与 CI；用固定前缀明确标注"非系统保护"。
    const MARK: &[u8] = b"PLMSEC-NO-DPAPI:";

    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = MARK.to_vec();
        out.extend_from_slice(data);
        Ok(out)
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        if !data.starts_with(MARK) {
            return Err("数据缺少本地保护标记".into());
        }
        Ok(data[MARK.len()..].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let secret = b"device-private-key-material-32bytes";
        let wrapped = protect(secret).unwrap();
        assert_ne!(wrapped, secret, "保护后不应与明文相同");
        assert_eq!(unprotect(&wrapped).unwrap(), secret);
    }
}
