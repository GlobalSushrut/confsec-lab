use conf_core::TransitionParams;

#[derive(Clone, Debug)]
pub struct SessionHandle {
    pub id: u64,
}

#[derive(Debug)]
pub enum TrustedEnvironmentError {
    StartFailed,
    ConfigFailed,
    FetchFailed,
}

pub trait TrustedEnvironment {
    fn start_session(&self) -> Result<SessionHandle, TrustedEnvironmentError>;
    fn send_config(&self, session: &SessionHandle, params: &TransitionParams) -> Result<(), TrustedEnvironmentError>;
    fn fetch_root(&self, session: &SessionHandle) -> Result<[u8; 32], TrustedEnvironmentError>;
}

pub struct LocalMockEnvironment;

impl TrustedEnvironment for LocalMockEnvironment {
    fn start_session(&self) -> Result<SessionHandle, TrustedEnvironmentError> {
        Ok(SessionHandle { id: 0 })
    }

    fn send_config(&self, _session: &SessionHandle, _params: &TransitionParams) -> Result<(), TrustedEnvironmentError> {
        Ok(())
    }

    fn fetch_root(&self, _session: &SessionHandle) -> Result<[u8; 32], TrustedEnvironmentError> {
        Ok([0u8; 32])
    }
}
