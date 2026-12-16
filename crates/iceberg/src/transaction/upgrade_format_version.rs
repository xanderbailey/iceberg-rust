// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use async_trait::async_trait;

use crate::Result;
use crate::TableUpdate::UpgradeFormatVersion;
use crate::error::invalid_data;
use crate::spec::{FormatVersion, TableProperties, check_encryption_key_id_unchanged};
use crate::table::Table;
use crate::transaction::action::{ActionCommit, StatelessAction};

/// A transaction action to upgrade a table's format version.
///
/// This action is used within a transaction to indicate that the
/// table's format version should be upgraded to a specified version.
/// The location remains optional until explicitly set via [`UpgradeFormatVersionAction::set_format_version`].
#[derive(Clone)]
pub struct UpgradeFormatVersionAction {
    format_version: Option<FormatVersion>,
}

impl UpgradeFormatVersionAction {
    /// Creates a new `UpgradeFormatVersionAction` with no version set.
    pub(crate) fn new() -> Self {
        UpgradeFormatVersionAction {
            format_version: None,
        }
    }

    /// Sets the target format version for the upgrade.
    ///
    /// # Arguments
    ///
    /// * `format_version` - The version to upgrade the table format to.
    ///
    /// # Returns
    ///
    /// Returns the updated `UpgradeFormatVersionAction` with the format version set.
    pub fn set_format_version(mut self, format_version: FormatVersion) -> Self {
        self.format_version = Some(format_version);
        self
    }
}

#[async_trait]
impl StatelessAction for UpgradeFormatVersionAction {
    async fn commit(&self, table: &Table) -> Result<ActionCommit> {
        let format_version = self.format_version.ok_or_else(|| {
            invalid_data!("FormatVersion is not set for UpgradeFormatVersionAction!")
        })?;

        let base_format_version = table.metadata().format_version();
        // A downgrade is left for the metadata builder to reject.
        if format_version > base_format_version {
            let key_id = table
                .metadata()
                .properties()
                .get(TableProperties::PROPERTY_ENCRYPTION_KEY_ID)
                .map(String::as_str);
            check_encryption_key_id_unchanged(base_format_version, key_id, format_version, key_id)?;
        }

        Ok(ActionCommit::new(
            vec![UpgradeFormatVersion { format_version }],
            vec![],
        ))
    }
}

#[cfg(test)]
mod tests {
    use as_any::Downcast;

    use crate::ErrorKind;
    use crate::spec::{FormatVersion, TableProperties};
    use crate::test_utils::make_encrypted_table;
    use crate::transaction::Transaction;
    use crate::transaction::action::{ActionEntry, ApplyTransactionAction};
    use crate::transaction::tests::make_v2_table;
    use crate::transaction::upgrade_format_version::UpgradeFormatVersionAction;

    #[test]
    fn test_upgrade_format_version() {
        let table = crate::transaction::tests::make_v1_table();
        let tx = Transaction::new(&table);
        let tx = tx
            .upgrade_table_version()
            .set_format_version(FormatVersion::V2)
            .apply(tx)
            .unwrap();

        assert_eq!(tx.actions.len(), 1);

        let action = (*tx.actions[0])
            .downcast_ref::<ActionEntry<UpgradeFormatVersionAction>>()
            .unwrap()
            .action();

        assert_eq!(action.format_version, Some(FormatVersion::V2));
    }

    #[tokio::test]
    async fn test_upgrade_format_version_rejects_v2_table_with_encryption_key_id() {
        let v2_table = make_v2_table();
        let mut metadata = v2_table.metadata().clone();
        metadata.properties.insert(
            TableProperties::PROPERTY_ENCRYPTION_KEY_ID.to_string(),
            "master-1".to_string(),
        );
        let table = v2_table.into_builder().metadata(metadata).build().unwrap();
        let tx = Transaction::new(&table);
        let mut tx = tx
            .upgrade_table_version()
            .set_format_version(FormatVersion::V3)
            .apply(tx)
            .unwrap();

        let err = tx.actions[0].commit(&table).await.err().unwrap();

        assert_eq!(err.kind(), ErrorKind::DataInvalid);
        assert_eq!(
            err.message(),
            "Cannot upgrade to v3 while encryption.key-id is set, remove it first"
        );
    }

    #[tokio::test]
    async fn test_upgrade_format_version_leaves_a_downgrade_to_the_metadata_builder() {
        let table = make_encrypted_table().await;
        let tx = Transaction::new(&table);
        let mut tx = tx
            .upgrade_table_version()
            .set_format_version(FormatVersion::V2)
            .apply(tx)
            .unwrap();
        let mut action_commit = tx.actions[0].commit(&table).await.unwrap();

        let err = Transaction::update_table_metadata(table, &action_commit.take_updates())
            .err()
            .unwrap();

        assert_eq!(err.kind(), ErrorKind::DataInvalid);
        assert_eq!(
            err.message(),
            "Cannot downgrade FormatVersion from v3 to v2"
        );
    }
}
