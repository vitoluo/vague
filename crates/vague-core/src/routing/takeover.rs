use std::io;
use std::net::{IpAddr, Ipv6Addr};

use smoltcp::wire::{IpAddress, IpCidr};
use vague_rule::FakeIpPools;

use super::RouteSnapshot;
use crate::platform;
use crate::platform::routing::takeover::TakeoverPlan;
use crate::tun::TunDevice;

/// 接管路由生命周期状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TakeoverState {
    Prepared,
    Committed,
    Finished,
}

/// 接管路由计划与生命周期句柄；提交前不写入系统路由。
pub struct RouteTakeover {
    plan: TakeoverPlan,
    state: TakeoverState,
}

impl RouteTakeover {
    /// 基于 TUN 创建前的路由快照检查 Fake-IP 冲突并准备路由；本函数不安装路由。
    pub fn prepare(
        device: &TunDevice,
        pre_tun_routes: &RouteSnapshot,
        network_exclusions: &[IpCidr],
        pools: FakeIpPools,
        ipv6_stack_available: bool,
    ) -> io::Result<Self> {
        Self::prepare_with_identity(
            device.routing_identity(),
            pre_tun_routes,
            network_exclusions,
            pools,
            ipv6_stack_available,
        )
    }

    /// 使用已提取的设备路由身份准备接管路由（供 `spawn_blocking` 无借用调用）。
    pub fn prepare_with_identity(
        identity: platform::tun::Identity,
        pre_tun_routes: &RouteSnapshot,
        network_exclusions: &[IpCidr],
        pools: FakeIpPools,
        ipv6_stack_available: bool,
    ) -> io::Result<Self> {
        let addresses = platform::tun::non_session_addresses(&identity)?;
        check_fake_ip_conflicts(pre_tun_routes, &addresses, &pools, ipv6_stack_available)?;

        let exclusions = network_exclusions
            .iter()
            .copied()
            .map(cidr_network)
            .collect::<Vec<_>>();
        let plan = TakeoverPlan::prepare(
            &identity,
            pre_tun_routes.ipv4(),
            pre_tun_routes.ipv6(),
            &exclusions,
            pools.v4_cidr(),
            pools.v6_cidr(),
            ipv6_stack_available,
        )?;

        Ok(Self {
            plan,
            state: TakeoverState::Prepared,
        })
    }

    /// 写入接管路由，并在 Linux 上安装策略规则。
    pub fn commit(&mut self) -> io::Result<()> {
        if self.state != TakeoverState::Prepared {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "接管路由提交已开始或资源已回收",
            ));
        }
        self.state = TakeoverState::Committed;
        self.plan.commit()
    }

    /// 回收本次运行安装的规则和路由。
    pub fn cleanup(&mut self) -> io::Result<()> {
        let result = self.plan.cleanup();
        if result.is_ok() {
            self.state = TakeoverState::Finished;
        }
        result
    }
}

impl Drop for RouteTakeover {
    fn drop(&mut self) {
        if self.state != TakeoverState::Finished
            && let Err(error) = self.cleanup()
        {
            crate::log::error(format_args!("回收本模块接管路由失败：{error}"));
        }
    }
}

fn check_fake_ip_conflicts(
    snapshot: &RouteSnapshot,
    interface_addresses: &[(IpAddr, u8)],
    pools: &FakeIpPools,
    ipv6_stack_available: bool,
) -> io::Result<()> {
    let (v4_addr, v4_prefix) = pools.v4_cidr();
    let (v6_addr, v6_prefix) = pools.v6_cidr();
    let mut active_pools = vec![IpCidr::new(IpAddress::Ipv4(v4_addr), v4_prefix)];
    if ipv6_stack_available {
        active_pools.push(IpCidr::new(IpAddress::Ipv6(v6_addr), v6_prefix));
    }

    for &(address, prefix) in interface_addresses {
        if !ipv6_stack_available && address.is_ipv6() {
            continue;
        }
        let cidr = ip_cidr(address, prefix).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("接口地址 {address} 的前缀长度 {prefix} 无效"),
            )
        })?;
        if active_pools
            .iter()
            .any(|pool| pool.contains_subnet(&cidr) || cidr.contains_subnet(pool))
        {
            return Err(fake_ip_conflict(format!(
                "接口地址/网段 {address}/{prefix}"
            )));
        }
    }

    let routes = if ipv6_stack_available {
        snapshot
            .ipv4()
            .iter()
            .chain(snapshot.ipv6())
            .collect::<Vec<_>>()
    } else {
        snapshot.ipv4().iter().collect::<Vec<_>>()
    };
    for route in routes {
        let Some(route_cidr) = ip_cidr(route.network(), route.prefix()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "原始路由快照包含无效前缀，无法安全检查 Fake-IP 冲突",
            ));
        };
        if active_pools
            .iter()
            .any(|pool| pool.contains_subnet(&route_cidr))
        {
            return Err(fake_ip_conflict(format!(
                "定向路由 {}/{}",
                route.network(),
                route.prefix()
            )));
        }
    }
    Ok(())
}

fn fake_ip_conflict(resource: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("Fake-IP 地址池与本机网络资源冲突，拒绝启动：{resource}"),
    )
}

fn ip_cidr(address: IpAddr, prefix: u8) -> Option<IpCidr> {
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= max_prefix).then(|| IpCidr::new(IpAddress::from(address), prefix))
}

fn cidr_network(cidr: IpCidr) -> (IpAddr, u8) {
    match cidr {
        IpCidr::Ipv4(cidr) => (IpAddr::V4(cidr.network().address()), cidr.prefix_len()),
        IpCidr::Ipv6(cidr) => {
            let prefix = cidr.prefix_len();
            let masked = if prefix == 0 {
                0
            } else {
                u128::from(cidr.address()) & (u128::MAX << (128 - prefix))
            };
            (IpAddr::V6(Ipv6Addr::from(masked)), prefix)
        }
    }
}

#[cfg(test)]
#[path = "takeover_test.rs"]
mod tests;
