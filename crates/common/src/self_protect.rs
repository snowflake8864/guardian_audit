//! 运维口令。
//!
//! token = YYYY + M(去前导0) + D(去前导0)，再 +1。
//! 例如 2026-09-09 → "2026"+"9"+"9" = 202699，+1 = 202700。
//! 支持 `veda <token>`、`veda <token> <0|1>` 和裸 token 三种写法。

/// 计算当日口令 token。
///
/// 日期换算不每次调 libc::localtime_r（要读 /etc/localtime、可能拿时区锁），
/// 改为"本地偏移按天缓存 + 纯算术换算"：localtime_r 一天最多触发一次。
pub fn daily_token() -> String {
    let now = std::time::SystemTime::now();
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (y, mo, d) = local_date_from_epoch(secs);
    format!("{}{}{}", y, mo, d)
        .parse::<u64>()
        .map(|n| n + 1)
        .unwrap_or(0)
        .to_string()
}

/// 校验输入是否为当日口令。接受：
///   - `veda <token>`
///   - `veda <token> <0|1>`（动作位忽略）
///   - 裸 `<token>`
pub fn verify(input: &str) -> bool {
    let mut parts = input.split_whitespace();
    let first = match parts.next() {
        Some(v) => v,
        None => return false,
    };
    let token = if first == "veda" {
        match parts.next() {
            Some(v) => v,
            None => return false,
        }
    } else {
        first
    };
    token == daily_token()
}

/// 本地时区相对 UTC 的秒偏移，按 UTC 日缓存（DST 跨日后自动重新取一次）。
fn local_utc_offset_secs(secs: u64) -> i64 {
    static CACHE: std::sync::Mutex<(i64, i64)> = std::sync::Mutex::new((i64::MIN, 0));
    let utc_day = (secs / 86_400) as i64;
    let mut guard = match CACHE.lock() {
        Ok(g) => g,
        // 曾在这个锁里 panic 过：复用内部值，别让口令从此永久算不出来
        Err(e) => e.into_inner(),
    };
    if guard.0 == utc_day {
        return guard.1;
    }
    let offset = unsafe {
        let t: libc::time_t = secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            // 取时区失败时退回 UTC，至少 token 是可计算的确定值
            0
        } else {
            tm.tm_gmtoff as i64
        }
    };
    *guard = (utc_day, offset);
    offset
}

/// epoch 秒 → 本地时区 (年, 月, 日)，与 `date +%Y%m%d` 一致。
fn local_date_from_epoch(secs: u64) -> (u32, u32, u32) {
    let local = secs as i64 + local_utc_offset_secs(secs);
    civil_from_days(local.div_euclid(86_400))
}

/// 自 1970-01-01 起的天数 → (年, 月, 日)。纯算术，无锁、无分配、无系统调用。
fn civil_from_days(days: i64) -> (u32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y } as u32, m, d)
}
