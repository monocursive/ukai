//! The macOS platform: policy inspection and the warm Linux microVM backend (`vm`).
//!
//! Native macOS Endpoint Security custody (J16/J17) has been retired (see
//! `docs/ARCHITECTURE.md`): macOS execution runs exclusively through the warm
//! Linux microVM (`--vm`). Non-VM `run` refuses before exec with
//! `unsupported_platform`, and `doctor` reports native capabilities
//! `unsupported`.

// J18 (jail-macos.md §6): the `--vm` tier — the warm guest platform, its
// wire protocol, transport record and the `vm stop` client.
#[cfg(target_os = "macos")]
pub mod vm;

use crate::capability::{Capability, CapabilityScope, CapabilityStatus, Requirement};
use crate::platform::{
    PlanRequest, Platform, PlatformIdentity, PreparedExecution, PreparedPlan,
    REASON_UNSUPPORTED_PLATFORM, Sinks, kernel_release,
};
use crate::records::{ErrorCode, ErrorStage, JailError, Os, Remediation};

/// The macOS platform implementation (inspection and explicit native refusal;
/// execution runs through [`vm::VmPlatform`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MacosPlatform;

/// Reads `kern.bootsessionuuid` on macOS, matching the boot-session convention
/// `gc` uses across PID reuse and reboots.
#[cfg(target_os = "macos")]
#[must_use]
pub fn boot_session_uuid() -> String {
    const NAME: &[u8] = b"kern.bootsessionuuid\0";
    let mut size = 0usize;
    // SAFETY: plain sysctlbyname queries with a fixed, kernel-known name;
    // the first call sizes the buffer, the second reads into it.
    unsafe {
        if libc::sysctlbyname(
            NAME.as_ptr().cast(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
            || size == 0
        {
            return String::new();
        }
        let mut buffer = vec![0u8; size];
        if libc::sysctlbyname(
            NAME.as_ptr().cast(),
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return String::new();
        }
        buffer.truncate(size);
        while buffer.last() == Some(&0) {
            buffer.pop();
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }
}

/// The supervisor's birth identity: pid, `kern.bootsessionuuid` and process
/// start in epoch seconds (`proc_pidinfo`'s `pbi_start_tvsec`), the convention
/// `gc`'s boot-facts reader uses across pid reuse and reboots.
#[cfg(target_os = "macos")]
#[must_use]
pub fn owner_identity() -> Option<crate::platform::OwnerIdentity> {
    // SAFETY: getpid takes no arguments.
    let pid = unsafe { libc::getpid() } as u32;
    let boot_id = boot_session_uuid();
    // SAFETY: `bsd` is a plain stack record the call fills within.
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: the out pointer and size name exactly `bsd`.
    let got = unsafe {
        libc::proc_pidinfo(
            pid as libc::pid_t,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut bsd).cast(),
            std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if got != std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int {
        return None;
    }
    Some(crate::platform::OwnerIdentity {
        pid,
        boot_id,
        start_time_ticks: bsd.pbi_start_tvsec,
    })
}

impl MacosPlatform {
    /// Refusal returned for native macOS execution: macOS runs through the
    /// warm Linux microVM (`--vm`).
    #[must_use]
    pub fn unsupported_error() -> JailError {
        JailError::new(
            ErrorCode::UnsupportedPlatform,
            ErrorStage::Probing,
            Remediation::Unsupported,
            "native macOS execution is retired; run on Linux or use the warm Linux microVM (`--vm`)"
                .to_owned(),
        )
    }

    /// The capability scope a requirement is reported at.
    fn scope_for(requirement: Requirement) -> CapabilityScope {
        match requirement {
            Requirement::SyscallFilter => CapabilityScope::Process,
            _ => CapabilityScope::Tree,
        }
    }

    /// Builds an unmeasured `unsupported` capability row for `requirement`.
    fn unsupported_row(requirement: Requirement) -> Capability {
        let reason_code = match requirement {
            Requirement::OwnerLossTermination => crate::capability::REASON_OWNER_LOSS_REQUIRES_VM,
            _ => REASON_UNSUPPORTED_PLATFORM,
        };
        Capability {
            name: requirement.to_string(),
            status: CapabilityStatus::Unsupported,
            mechanism: None,
            scope: Self::scope_for(requirement),
            measured_at: None,
            reason_code: Some(reason_code.to_owned()),
            evidence_ref: None,
        }
    }
}

impl Platform for MacosPlatform {
    fn identity(&self) -> PlatformIdentity {
        PlatformIdentity {
            os: Os::Macos,
            arch: std::env::consts::ARCH.to_owned(),
            kernel: kernel_release(),
        }
    }

    fn owner_identity(&self) -> Option<crate::platform::OwnerIdentity> {
        #[cfg(target_os = "macos")]
        {
            owner_identity()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    fn probe(&self, plan: &PlanRequest) -> Vec<Capability> {
        plan.requirements
            .iter()
            .copied()
            .map(Self::unsupported_row)
            .collect()
    }

    fn probe_all(&self, plan: &PlanRequest) -> Vec<Capability> {
        self.probe(plan)
    }

    fn prepare(
        &self,
        _plan: PreparedPlan,
        _sinks: Sinks,
    ) -> Result<Box<dyn PreparedExecution>, JailError> {
        Err(Self::unsupported_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ProfileName, ResolveInputs, ScratchRoot};

    fn plan_for(profile: ProfileName) -> PlanRequest {
        let baseline = crate::profiles::baseline(profile, Os::Macos, &|_| None);
        let inputs = ResolveInputs {
            platform: Os::Macos,
            base_profile: profile,
            policy_name: profile.as_str().to_owned(),
            baseline,
            workspace: b"/work".to_vec(),
            scratch: ScratchRoot::Managed,
            vendor_state: None,
            operator_home: None,
            translation_prefixes: Vec::new(),
            layers: Vec::new(),
        };
        let resolved = crate::policy::resolve(&inputs).expect("resolves");
        PlanRequest {
            guest_program: None,
            snapshot: resolved.snapshot,
            requirements: resolved.requirements,
        }
    }

    #[test]
    fn native_macos_reports_every_requirement_unsupported_and_unmeasured() {
        for profile in [ProfileName::Tool, ProfileName::Agent, ProfileName::Build] {
            let plan = plan_for(profile);
            let capabilities = MacosPlatform.probe(&plan);
            assert_eq!(capabilities.len(), plan.requirements.len());
            for capability in &capabilities {
                assert_eq!(capability.status, CapabilityStatus::Unsupported);
                assert!(!capability.satisfies());
                assert_eq!(capability.measured_at, None);
                assert_eq!(
                    capability.reason_code.as_deref(),
                    Some(REASON_UNSUPPORTED_PLATFORM)
                );
            }
        }
    }

    #[test]
    fn prepare_refuses_rather_than_returning_a_successful_no_op() {
        let plan = plan_for(ProfileName::Tool);
        let prepared = MacosPlatform.prepare(
            PreparedPlan {
                attempt_id: "att_00000000-0000-4000-8000-000000000001".to_owned(),
                attempt_dir: std::path::PathBuf::from("/nonexistent"),
                request: plan,
                argv: vec![b"/bin/true".to_vec()],
                prepare_deadline: crate::platform::ContinuousDeadline::after(
                    std::time::Duration::from_secs(30),
                ),
                workspace: std::path::PathBuf::from("/work"),
                config_dir: std::path::PathBuf::from("/nonexistent"),
                launch_name: None,
                launch: None,
                #[cfg(target_os = "macos")]
                guest_launch: None,
                proxy: None,
                pinned_roots: Vec::new(),
                exec_pins: Vec::new(),
            },
            Sinks { trace: None },
        );
        let error = match prepared {
            Ok(_) => panic!("macOS native prepare must refuse"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::UnsupportedPlatform);
        assert_eq!(error.exit_code(), 125);
    }
}
