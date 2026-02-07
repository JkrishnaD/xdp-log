#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::{kprobe, map, xdp},
    maps::RingBuf,
    programs::{ProbeContext, XdpContext},
};
use aya_log_ebpf::info;
use xdp_log_common::Data;

#[xdp]
pub fn xdp_log(ctx: XdpContext) -> u32 {
    match try_xdp_log(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn try_xdp_log(ctx: XdpContext) -> Result<u32, u32> {
    info!(&ctx, "received a packet");
    Ok(xdp_action::XDP_PASS)
}

// 1
#[map]
static OUTPUT: RingBuf = RingBuf::with_byte_size(4096, 0);

#[kprobe]
pub fn hello(ctx: ProbeContext) -> u32 {
    // 2
    let mut data: Data = unsafe { core::mem::zeroed() };

    // 3
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
    data.pid = pid;
    data.uid = uid;

    // 4
    let comm = bpf_get_current_comm().unwrap_or([0; 16]);
    data.command = comm;
    // 5
    data.message.copy_from_slice(b"hello world\0");

    // 6
    if let Some(mut buf) = OUTPUT.reserve::<Data>(0) { // 7
        buf.write(data);
        buf.submit(0);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
