use crate::account::*;

#[test]
fn rollover_states_block_other_operations_and_only_resume_saved_key() {
    for (phase, expected) in [
        (KeyRotationPhase::Prepared, AccountAction::SendKeyChange),
        (KeyRotationPhase::Pending, AccountAction::ReconcileKeyChange),
        (
            KeyRotationPhase::Confirmed,
            AccountAction::FinalizeKeyChange,
        ),
    ] {
        let rotation = KeyRotation {
            new_thumbprint: "new".into(),
            phase,
        };
        for operation in [
            AccountOperation::Inspect,
            AccountOperation::Register,
            AccountOperation::Select,
            AccountOperation::Update,
            AccountOperation::Deactivate,
        ] {
            assert_eq!(
                account_action(
                    operation,
                    AccountRecordState::Registered,
                    DeactivationState::NotRequested,
                    Some(&AccountStatus::Valid),
                    Some(&rotation)
                ),
                Err(AccountStateError::KeyRotationUncertain)
            );
        }
        assert_eq!(
            account_action(
                AccountOperation::RotateKey,
                AccountRecordState::Registered,
                DeactivationState::NotRequested,
                Some(&AccountStatus::Valid),
                Some(&rotation)
            ),
            Ok(expected)
        );
    }
    for operation in [AccountOperation::Update, AccountOperation::RotateKey] {
        assert_eq!(
            account_action(
                operation,
                AccountRecordState::RegistrationPending,
                DeactivationState::NotRequested,
                None,
                None
            ),
            Err(AccountStateError::NotRegistered)
        );
    }
}

#[test]
fn registration_and_deactivation_return_explicit_next_actions() {
    for (operation, registration, expected) in [
        (
            AccountOperation::Register,
            AccountRecordState::RegistrationPending,
            Ok(AccountAction::LookupExisting),
        ),
        (
            AccountOperation::Register,
            AccountRecordState::Registered,
            Ok(AccountAction::Inspect),
        ),
        (
            AccountOperation::Deactivate,
            AccountRecordState::RegistrationPending,
            Err(AccountStateError::NotRegistered),
        ),
        (
            AccountOperation::Deactivate,
            AccountRecordState::Registered,
            Ok(AccountAction::SendDeactivation),
        ),
        (
            AccountOperation::Select,
            AccountRecordState::Registered,
            Ok(AccountAction::Select),
        ),
    ] {
        assert_eq!(
            account_action(
                operation,
                registration,
                DeactivationState::NotRequested,
                Some(&AccountStatus::Valid),
                None
            ),
            expected
        );
    }
}

#[test]
fn uncertain_or_inactive_accounts_cannot_authorize_new_mutations() {
    for operation in [
        AccountOperation::Register,
        AccountOperation::Select,
        AccountOperation::Deactivate,
    ] {
        for registration in [
            AccountRecordState::RegistrationPending,
            AccountRecordState::Registered,
        ] {
            for status in [
                AccountStatus::Valid,
                AccountStatus::Revoked,
                AccountStatus::Deactivated,
                AccountStatus::Unknown("future".into()),
            ] {
                assert_eq!(
                    account_action(
                        operation,
                        registration,
                        DeactivationState::Pending,
                        Some(&status),
                        None
                    ),
                    Err(AccountStateError::ReconciliationRequired)
                );
            }
        }
        for status in [
            AccountStatus::Revoked,
            AccountStatus::Deactivated,
            AccountStatus::Unknown("future".into()),
        ] {
            assert_eq!(
                account_action(
                    operation,
                    AccountRecordState::Registered,
                    DeactivationState::NotRequested,
                    Some(&status),
                    None
                ),
                Err(AccountStateError::NotActive)
            );
        }
    }
    assert_eq!(
        account_action(
            AccountOperation::Deactivate,
            AccountRecordState::Registered,
            DeactivationState::Confirmed,
            Some(&AccountStatus::Deactivated),
            None
        ),
        Ok(AccountAction::AlreadyDeactivated)
    );
    assert_eq!(
        account_action(
            AccountOperation::Select,
            AccountRecordState::Registered,
            DeactivationState::Confirmed,
            None,
            None
        ),
        Err(AccountStateError::NotActive)
    );
}

#[test]
fn only_authoritative_known_observations_resolve_uncertain_deactivation() {
    assert_eq!(
        observed_deactivation(DeactivationState::Pending, &AccountStatus::Valid),
        DeactivationState::NotRequested
    );
    assert_eq!(
        observed_deactivation(DeactivationState::Pending, &AccountStatus::Deactivated),
        DeactivationState::Confirmed
    );
    assert_eq!(
        observed_deactivation(DeactivationState::Pending, &AccountStatus::Revoked),
        DeactivationState::Pending
    );
    assert_eq!(
        observed_deactivation(
            DeactivationState::Pending,
            &AccountStatus::Unknown("future".into())
        ),
        DeactivationState::Pending
    );
}
