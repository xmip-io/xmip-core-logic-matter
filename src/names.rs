//! What Matter calls its clusters, their commands and its general statuses, by
//! the numbers it sends them under.

use std::borrow::Cow;

use logic::LogicError;

/// A cluster's id and name, and the commands it defines by id and name.
type Cluster = (u32, &'static str, &'static [(u32, &'static str)]);

/// Clusters this technology names; any other is named by its hex id.
const CLUSTERS: &[Cluster] = &[
    (
        0x0003,
        "Identify",
        &[(0x00, "Identify"), (0x40, "TriggerEffect")],
    ),
    (
        0x0004,
        "Groups",
        &[
            (0x00, "AddGroup"),
            (0x01, "ViewGroup"),
            (0x02, "GetGroupMembership"),
            (0x03, "RemoveGroup"),
            (0x04, "RemoveAllGroups"),
            (0x05, "AddGroupIfIdentifying"),
        ],
    ),
    (
        0x0006,
        "OnOff",
        &[
            (0x00, "Off"),
            (0x01, "On"),
            (0x02, "Toggle"),
            (0x40, "OffWithEffect"),
            (0x41, "OnWithRecallGlobalScene"),
            (0x42, "OnWithTimedOff"),
        ],
    ),
    (
        0x0008,
        "LevelControl",
        &[
            (0x00, "MoveToLevel"),
            (0x01, "Move"),
            (0x02, "Step"),
            (0x03, "Stop"),
            (0x04, "MoveToLevelWithOnOff"),
            (0x05, "MoveWithOnOff"),
            (0x06, "StepWithOnOff"),
            (0x07, "StopWithOnOff"),
        ],
    ),
    (
        0x003C,
        "AdministratorCommissioning",
        &[
            (0x00, "OpenCommissioningWindow"),
            (0x01, "OpenBasicCommissioningWindow"),
            (0x02, "RevokeCommissioning"),
        ],
    ),
    (
        0x0101,
        "DoorLock",
        &[
            (0x00, "LockDoor"),
            (0x01, "UnlockDoor"),
            (0x03, "UnlockWithTimeout"),
        ],
    ),
    (
        0x0102,
        "WindowCovering",
        &[
            (0x00, "UpOrOpen"),
            (0x01, "DownOrClose"),
            (0x02, "StopMotion"),
            (0x05, "GoToLiftPercentage"),
            (0x08, "GoToTiltPercentage"),
        ],
    ),
];

/// The general status codes the Interaction Model defines.
pub(crate) const STATUSES: &[(u8, &str)] = &[
    (0x00, "SUCCESS"),
    (0x01, "FAILURE"),
    (0x7D, "INVALID_SUBSCRIPTION"),
    (0x7E, "UNSUPPORTED_ACCESS"),
    (0x7F, "UNSUPPORTED_ENDPOINT"),
    (0x80, "INVALID_ACTION"),
    (0x81, "UNSUPPORTED_COMMAND"),
    (0x85, "INVALID_COMMAND"),
    (0x86, "UNSUPPORTED_ATTRIBUTE"),
    (0x87, "CONSTRAINT_ERROR"),
    (0x88, "UNSUPPORTED_WRITE"),
    (0x89, "RESOURCE_EXHAUSTED"),
    (0x8B, "NOT_FOUND"),
    (0x8C, "UNREPORTABLE_ATTRIBUTE"),
    (0x8D, "INVALID_DATA_TYPE"),
    (0x8F, "UNSUPPORTED_READ"),
    (0x92, "DATA_VERSION_MISMATCH"),
    (0x94, "TIMEOUT"),
    (0x9C, "BUSY"),
    (0xC3, "UNSUPPORTED_CLUSTER"),
    (0xC5, "NO_UPSTREAM_SUBSCRIPTION"),
    (0xC6, "NEEDS_TIMED_INTERACTION"),
    (0xC7, "UNSUPPORTED_EVENT"),
    (0xC8, "PATHS_EXHAUSTED"),
    (0xC9, "TIMED_REQUEST_MISMATCH"),
    (0xCA, "FAILSAFE_REQUIRED"),
    (0xCB, "INVALID_IN_STATE"),
    (0xCC, "NO_COMMAND_RESPONSE"),
];

fn cluster(id: u32) -> Option<&'static Cluster> {
    CLUSTERS.iter().find(|entry| entry.0 == id)
}

/// `0x1F` or `31` as a number.
pub(crate) fn parse_id(text: &str) -> Option<u32> {
    text.strip_prefix("0x").map_or_else(
        || text.parse().ok(),
        |hex| u32::from_str_radix(hex, 16).ok(),
    )
}

/// The cluster's name, or its hex id where this technology has no name.
pub(crate) fn cluster_name(id: u32) -> Cow<'static, str> {
    cluster(id).map_or_else(|| format!("0x{id:04X}").into(), |entry| entry.1.into())
}

pub(crate) fn command_name(cluster_id: u32, id: u32) -> Cow<'static, str> {
    cluster(cluster_id)
        .and_then(|entry| entry.2.iter().find(|command| command.0 == id))
        .map_or_else(|| format!("0x{id:02X}").into(), |command| command.1.into())
}

pub(crate) fn cluster_id(name: &str) -> Result<u32, LogicError> {
    CLUSTERS
        .iter()
        .find(|entry| entry.1 == name)
        .map(|entry| entry.0)
        .or_else(|| parse_id(name))
        .ok_or_else(|| LogicError::new(format!("{name:?} is not a cluster this node knows")))
}

pub(crate) fn command_id(cluster_id: u32, name: &str) -> Result<u32, LogicError> {
    cluster(cluster_id)
        .and_then(|entry| entry.2.iter().find(|command| command.1 == name))
        .map(|command| command.0)
        .or_else(|| parse_id(name))
        .ok_or_else(|| {
            LogicError::new(format!(
                "{name:?} is not a command of cluster {}",
                cluster_name(cluster_id)
            ))
        })
}
