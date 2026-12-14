//! The six roles of decision 0010 §15.4, adopted by 0023 §3, and what each may do in C1.
//!
//! A role is a permission in the workflow only. Authority on a node is still only a key in that
//! node's own grant (0015 §2).

use serde::{Deserialize, Serialize};

/// An operator's role in a tenant (tenant-wide in the MVP; narrowing is C9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Reads the tenant's fleets and members.
    Viewer,
    /// Proposes releases (C3).
    Editor,
    /// Attaches a signature from a registered signer (C3).
    Approver,
    /// Fleet settings, enrolment, waves, pause and resume (C2 to C4).
    FleetAdmin,
    /// Members, roles, sign-in policy and fleets.
    TenantOwner,
    /// Reads everything, the audit included, and changes nothing.
    Auditor,
}

/// What a request needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Read the tenant's fleets and members.
    Read,
    /// Change members, roles and sign-in policy (CAs, revoked key ids).
    ManageMembers,
    /// Create fleets.
    ManageFleets,
    /// Read the tenant's audit.
    ReadAudit,
    /// Export the whole tenant (0023 §3).
    Export,
}

impl Role {
    /// Every role.
    pub const ALL: [Role; 6] = [
        Role::Viewer,
        Role::Editor,
        Role::Approver,
        Role::FleetAdmin,
        Role::TenantOwner,
        Role::Auditor,
    ];

    /// The role's name, as the API and the database write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Editor => "editor",
            Role::Approver => "approver",
            Role::FleetAdmin => "fleet-admin",
            Role::TenantOwner => "tenant-owner",
            Role::Auditor => "auditor",
        }
    }

    /// The role named `name`, or `None`.
    pub fn parse(name: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == name)
    }

    /// Whether this role may do `permission`.
    pub fn allows(self, permission: Permission) -> bool {
        match permission {
            Permission::Read => true,
            Permission::ManageMembers | Permission::ManageFleets | Permission::Export => {
                self == Role::TenantOwner
            }
            Permission::ReadAudit => matches!(self, Role::TenantOwner | Role::Auditor),
        }
    }
}
