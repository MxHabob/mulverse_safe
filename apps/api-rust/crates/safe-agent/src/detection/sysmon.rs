//! Pull subscription keeps Win32 handles on the collector thread. Drop the
//! subscription before closing its signal, including on stale-log reconnect.
use super::MAX_XML;
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        EventLog::*,
        Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
    },
};

struct Event(EVT_HANDLE);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
pub struct Subscription {
    stream: Event,
    signal: OwnedHandle,
    buffer: Vec<u16>,
}

impl Subscription {
    pub fn open() -> Result<Self, ()> {
        let raw = unsafe { CreateEventW(null(), 1, 1, null()) };
        if raw.is_null() {
            return Err(());
        }
        // SAFETY: raw is a new, exclusively owned kernel event.
        let signal = unsafe { OwnedHandle::from_raw_handle(raw) };
        let path = windows_sys::core::w!("Microsoft-Windows-Sysmon/Operational");
        let query = windows_sys::core::w!(
            "*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and TimeCreated[timediff(@SystemTime) <= 600000] and (EventID=1 or EventID=3 or EventID=11 or EventID=15 or EventID=23 or EventID=26 or EventID=29 or EventID=255)]]"
        );
        let stream = unsafe {
            EvtSubscribe(
                0,
                raw,
                path,
                query,
                0,
                null(),
                None,
                EvtSubscribeStartAtOldestRecord | EvtSubscribeStrict,
            )
        };
        if stream == 0 {
            return Err(());
        }
        Ok(Self {
            stream: Event(stream),
            signal,
            buffer: vec![0; MAX_XML / 2],
        })
    }

    pub fn poll(&mut self, mut accept: impl FnMut(Result<String, ()>)) -> Result<(), ()> {
        let signal = self.signal.as_raw_handle();
        match unsafe { WaitForSingleObject(signal, 300) } {
            WAIT_TIMEOUT => return Ok(()),
            WAIT_OBJECT_0 => (),
            _ => return Err(()),
        }
        // Reset before draining so a notification arriving during the drain is retained.
        if unsafe { ResetEvent(signal) } == 0 {
            return Err(());
        }
        loop {
            if crate::STOP.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(());
            }
            let mut event = 0;
            let mut returned = 0;
            if unsafe { EvtNext(self.stream.0, 1, &mut event, 100, 0, &mut returned) } == 0 {
                return match unsafe { GetLastError() } {
                    ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT => Ok(()),
                    _ => Err(()),
                };
            }
            if returned != 1 || event == 0 {
                return Err(());
            }
            let handle = Event(event);
            let mut used = 0;
            let mut count = 0;
            // SAFETY: EvtRender receives the exact writable byte length of this UTF-16 buffer.
            let ok = unsafe {
                EvtRender(
                    0,
                    handle.0,
                    EvtRenderEventXml,
                    MAX_XML as u32,
                    self.buffer.as_mut_ptr().cast(),
                    &mut used,
                    &mut count,
                )
            };
            let xml = self
                .buffer
                .get(..used as usize / 2)
                .filter(|_| ok != 0 && used.is_multiple_of(2))
                .and_then(|v| v.strip_suffix(&[0]))
                .ok_or(())
                .and_then(|v| String::from_utf16(v).map_err(|_| ()));
            accept(xml);
        }
    }
}
