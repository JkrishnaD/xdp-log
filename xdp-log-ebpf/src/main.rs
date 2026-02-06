#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::generated::bpf_get_current_uid_gid,
    macros::{kprobe, map, xdp},
    maps::HashMap,
    programs::{ProbeContext, XdpContext},
};
use aya_log_ebpf::info;
use network_types::eth::EthHdr;

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    match try_xdp_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[xdp]
pub fn xdp_log(ctx: XdpContext) -> u32 {
    match unsafe { try_xdp_log(ctx) } {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

unsafe fn try_xdp_log(ctx: XdpContext) -> Result<u32, u32> {
    info!(&ctx, "received a packet");
    Ok(xdp_action::XDP_PASS)
}

#[map(name = "COUNTER_TABLE")]
static mut COUNTER_TABLE: HashMap<u32, u64> = HashMap::<u32, u64>::with_max_entries(1024, 0);

#[kprobe]
pub fn hello(ctx: ProbeContext) -> u32 {
    info!(&ctx, "Hello World!");
    unsafe {
        let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;

        let map = &mut *core::ptr::addr_of_mut!(COUNTER_TABLE);

        let counter = match map.get_ptr(&uid) {
            Some(ptr) => core::ptr::read(ptr),
            None => 0,
        };

        let _ = map.insert(&uid, &(counter + 1), 0);
    }
    0
}

fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let _ethhdr: *const EthHdr = ptr_at(&ctx, 0)?;

    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();

    let size = mem::size_of::<T>();

    if start + offset + size > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
