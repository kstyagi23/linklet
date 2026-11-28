use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::{Zeroize, Zeroizing};

use crate::{NodeError, Result};

struct Allocation(*mut c_void);
impl Drop for Allocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

unsafe fn sid_text(sid: *mut c_void) -> Result<String> {
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(NodeError::Storage);
    }
    let _allocation = Allocation(text.cast());
    let mut length = 0;
    while unsafe { *text.add(length) } != 0 {
        length += 1;
        if length > 256 {
            return Err(NodeError::Storage);
        }
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) })
        .map_err(|_| NodeError::Storage)
}

fn current_sid() -> Result<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(NodeError::Storage);
        }
        let result = (|| {
            let mut length = 0;
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut length);
            if length == 0 || length > 65536 {
                return Err(NodeError::Storage);
            }
            let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
            if GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            ) == 0
            {
                return Err(NodeError::Storage);
            }
            sid_text((*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid)
        })();
        CloseHandle(token);
        result
    }
}

pub fn create_private_directory(path: &Path) -> Result {
    if path.exists() {
        return check_private(path, true);
    }
    let sid = current_sid()?;
    let descriptor = format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let descriptor: Vec<_> = descriptor.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut security = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut security,
            null_mut(),
        ) == 0
        {
            return Err(NodeError::Storage);
        }
        let _allocation = Allocation(security);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security,
            bInheritHandle: 0,
        };
        let mut missing = Vec::new();
        let mut parent = Some(path);
        while let Some(directory) = parent {
            if directory.exists() {
                break;
            }
            missing.push(directory);
            parent = directory.parent();
        }
        for directory in missing.into_iter().rev() {
            if CreateDirectoryW(wide(directory).as_ptr(), &attributes) == 0 {
                return Err(NodeError::Storage);
            }
        }
    }
    check_private(path, true)
}

pub fn check_private(path: &Path, directory: bool) -> Result {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| NodeError::Storage)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(NodeError::Storage);
    }
    let current = current_sid()?;
    let allowed = |sid: &str| sid == current || sid == "S-1-5-18" || sid == "S-1-5-32-544";
    unsafe {
        let mut owner = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        if GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        ) != 0
        {
            return Err(NodeError::Storage);
        }
        let _allocation = Allocation(descriptor);
        if owner.is_null() || dacl.is_null() || !allowed(&sid_text(owner)?) || (*dacl).AceCount == 0
        {
            return Err(NodeError::Storage);
        }
        for index in 0..(*dacl).AceCount {
            let mut ace = null_mut();
            if GetAce(dacl, index as u32, &mut ace) == 0 || ace.is_null() {
                return Err(NodeError::Storage);
            }
            let header = &*(ace.cast::<ACE_HEADER>());
            // Unknown/object/callback ACEs cannot prove an owner-only store.
            if header.AceType != 0
                || (header.AceSize as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(NodeError::Storage);
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            let sid = std::ptr::addr_of_mut!((*ace).SidStart).cast();
            if !allowed(&sid_text(sid)?) {
                return Err(NodeError::Storage);
            }
        }
    }
    Ok(())
}

pub fn protect(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    transform(bytes, true)
}
pub fn unprotect(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    transform(bytes, false)
}

fn transform(bytes: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let length: u32 = bytes.len().try_into().map_err(|_| NodeError::Storage)?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: length,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let description: Vec<u16> = "Linklet Node protected state"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let success = if encrypt {
            CryptProtectData(
                &input,
                description.as_ptr(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if success == 0 || output.pbData.is_null() {
            return Err(NodeError::Storage);
        }
        let _allocation = Allocation(output.pbData.cast());
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let bytes = Zeroizing::new(data.to_vec());
        data.zeroize();
        Ok(bytes)
    }
}

pub fn replace(source: &Path, destination: &Path) -> Result {
    if unsafe {
        MoveFileExW(
            wide(source).as_ptr(),
            wide(destination).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(NodeError::Storage);
    }
    Ok(())
}
