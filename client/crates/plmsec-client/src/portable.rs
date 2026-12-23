//! PLM 交换文件。文件本体只在本机读写，审批通过才发送明文。
use super::{new_file_id, Client, ClientError, Progress, ProgressSink, Result};
use crate::shared_key;
use plmsec_crypto::{decrypt_body, encrypt, generate_dek, read_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
};
use zeroize::Zeroizing;

const MAX_DELIVERY: u64 = 63 * 1024 * 1024;
const MAX_LOCAL: u64 = 1 << 40;

struct Measured<'a, T> {
    stream: T,
    sha: Sha256,
    stage: &'static str,
    total: u64,
    done: u64,
    progress: &'a ProgressSink,
}

impl<'a, T> Measured<'a, T> {
    fn new(stream: T, stage: &'static str, total: u64, progress: &'a ProgressSink) -> Self {
        progress(Progress::new(stage, 0, total));
        Self {
            stream,
            sha: Sha256::new(),
            stage,
            total,
            done: 0,
            progress,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        self.sha.update(bytes);
        let previous = self.done;
        self.done += bytes.len() as u64;
        if previous >> 22 != self.done >> 22 || (previous < self.total && self.done == self.total) {
            (self.progress)(Progress::new(self.stage, self.done, self.total));
        }
    }
}

impl<T: Read> Read for Measured<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read(buf)?;
        self.update(&buf[..n]);
        Ok(n)
    }
}

impl<T: Write> Write for Measured<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.total - self.done {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "文件长度异常"));
        }
        let n = self.stream.write(buf)?;
        self.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn silent() -> ProgressSink {
    std::sync::Arc::new(|_| {})
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Metadata {
    format: String,
    tenant: String,
    owner: String,
    file_id: String,
    file_name: String,
    key: String,
    version: u32,
    wrapped: String,
}

fn invalid() -> ClientError {
    ClientError::Format("文件不属于当前企业、内容损坏或与申请不一致".into())
}

impl Client {
    fn portable_key(&self, key: &str, version: u32) -> Result<Zeroizing<[u8; 32]>> {
        let me = self.api.keys_me()?;
        if me["deviceStatus"] != "APPROVED"
            || me["deviceFingerprint"] != self.local_fingerprint()?
            || !me["shared"]["myEnvelopes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|p| p["kekId"] == key && p["version"] == version)
        {
            return Err(ClientError::Key(
                "请让管理员确认这台电脑的文件访问权限".into(),
            ));
        }
        Ok(Zeroizing::new(
            self.shared.kek_for(&self.api, key, version)?,
        ))
    }

    pub fn seal_portable(&self, src: &Path, out: &mut File) -> Result<()> {
        self.seal_with_progress(src, out, &silent())
    }

    pub fn seal_with_progress(
        &self,
        src: &Path,
        out: &mut File,
        progress: &ProgressSink,
    ) -> Result<()> {
        let mut input = File::open(src)?;
        let len = input.metadata()?.len();
        if !(1..=MAX_LOCAL).contains(&len) {
            return Err(ClientError::Config(
                "请选择非空且不超过 1 TiB 的文件".into(),
            ));
        }
        let mut prefix = [0; 4];
        if len >= 4 {
            input.read_exact(&mut prefix)?;
            if &prefix == b"TRD1" {
                return Err(ClientError::Config("文件已经加密，请选择原件".into()));
            }
            input.rewind()?;
        }
        let mut first = Measured::new((&mut input).take(len), "hashing", len, progress);
        io::copy(&mut first, &mut io::sink())?;
        let digest: [u8; 32] = first.sha.finalize().into();
        input.rewind()?;
        let me = self.api.keys_me()?;
        let key = me["shared"]["kekId"]
            .as_str()
            .ok_or_else(invalid)?
            .to_owned();
        let version = me["shared"]["activeVersion"].as_u64().ok_or_else(invalid)? as u32;
        let kek = self.portable_key(&key, version)?;
        let dek = Zeroizing::new(generate_dek());
        let meta = Metadata {
            format: "PLM1".into(),
            tenant: self.profile.tenant_code.clone(),
            owner: self.profile.user_id.clone(),
            file_id: new_file_id(),
            file_name: src
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(invalid)?
                .into(),
            wrapped: shared_key::wrap_dek(&kek, &key, version, &dek[..])?,
            key,
            version,
        };
        let json = serde_json::to_string(&meta).map_err(|_| invalid())?;
        let mut checked = Measured::new(input.take(len + 1), "encrypt", len, progress);
        encrypt(&mut checked, out, &dek[..], len, Some(&digest), Some(&json))?;
        if checked.done != len || <[u8; 32]>::from(checked.sha.finalize()) != digest {
            return Err(ClientError::Config(
                "加密过程中文件有变化，请保存后重试".into(),
            ));
        }
        Ok(())
    }

    fn decrypt_into(
        &self,
        mut src: impl Read,
        dest: impl Write,
        expected: Option<(&str, &str)>,
        progress: &ProgressSink,
    ) -> Result<()> {
        let limit = if expected.is_some() {
            MAX_DELIVERY
        } else {
            MAX_LOCAL
        };
        let header = read_header(&mut src)?;
        let meta: Metadata = serde_json::from_slice(header.meta.as_deref().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if meta.format != "PLM1"
            || meta.tenant != self.profile.tenant_code
            || !(1..=limit).contains(&header.plain_length)
            || expected.is_some_and(|(id, name)| id != meta.file_id || name != meta.file_name)
        {
            return Err(invalid());
        }
        let kek = self.portable_key(&meta.key, meta.version)?;
        let dek = Zeroizing::new(shared_key::unwrap_dek(&kek, &meta.key, &meta.wrapped)?);
        let mut checked = Measured::new(dest, "decrypt", header.plain_length, progress);
        decrypt_body(&mut src, &mut checked, &dek[..], &header)?;
        if <[u8; 32]>::from(checked.sha.finalize()) != header.plain_sha256 {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn open_portable(&self, src: &Path, out: &mut File) -> Result<()> {
        self.open_with_progress(src, out, &silent())
    }

    /// 调用方仅在校验通过后发布临时文件。
    pub fn open_with_progress(
        &self,
        src: &Path,
        out: &mut File,
        progress: &ProgressSink,
    ) -> Result<()> {
        let result = self.decrypt_into(File::open(src)?, &mut *out, None, progress);
        if result.is_err() {
            out.set_len(0)?;
        }
        result
    }

    pub fn decide_plm(&self, id: &str, file: &str, approve: bool) -> Result<()> {
        let me = self.api.keys_me()?;
        let item = me["plmRequests"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["id"] == id && r["fileId"] == file)
            .ok_or_else(|| ClientError::Config("申请已结束或无权处理".into()))?;
        if !approve {
            return self.api.deliver(id, file, None);
        }
        let name = item["fileName"].as_str().ok_or_else(invalid)?;
        let mut data = Zeroizing::new(Vec::new());
        self.decrypt_into(
            self.api.plm_cipher(id)?,
            &mut *data,
            Some((file, name)),
            &silent(),
        )?;
        self.api.deliver(id, file, Some(std::mem::take(&mut *data)))
    }
}
