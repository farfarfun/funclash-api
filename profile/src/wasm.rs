use std::cell::RefCell;

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

// The worker copies one UTF-8 request in and one response out before the next call.
#[no_mangle]
pub extern "C" fn input(length: usize) -> *mut u8 {
    BUFFER.with_borrow_mut(|buffer| {
        buffer.clear();
        if length > 64 * 1024 * 1024 || buffer.try_reserve(length).is_err() {
            return std::ptr::null_mut();
        }
        buffer.resize(length, 0);
        buffer.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn group_order() -> usize {
    BUFFER.with_borrow_mut(|buffer| {
        let result = std::str::from_utf8(buffer)
            .ok()
            .and_then(crate::profile::group_order);
        *buffer = result.unwrap_or_default().into_bytes();
        buffer.len()
    })
}

#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    BUFFER.with_borrow(|buffer| buffer.as_ptr())
}
