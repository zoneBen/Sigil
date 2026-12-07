use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileComponent {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineProfile {
    pub machine_id: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub collected_at: Option<i64>,
    #[serde(default)]
    pub components: Vec<ProfileComponent>,
}

impl MachineProfile {
    pub fn normalized_components(&self) -> BTreeSet<(String, String)> {
        self.components
            .iter()
            .map(|c| (c.kind.to_ascii_lowercase(), c.value.to_ascii_lowercase()))
            .collect()
    }

    pub fn machine_id_lower(&self) -> String {
        self.machine_id.to_ascii_lowercase()
    }
}
