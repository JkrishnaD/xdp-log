#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::Array,
    programs::XdpContext,
};
use aya_log_ebpf::info;

#[xdp]
pub fn xdp_log(ctx: XdpContext) -> u32 {
    match try_xdp_log(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[map(name = "COUNTER")]
static COUNTER: Array<u32> = Array::with_max_entries(1, 0);

fn try_xdp_log(ctx: XdpContext) -> Result<u32, u32> {
    info!(&ctx, "Hello World!");

    let key: u32 = 0;
    if let Some(counter) = COUNTER.get_ptr_mut(key) {
        unsafe {
            *counter += 1;
        }
    }
    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
