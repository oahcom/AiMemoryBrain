use memory_domain::OpaqueId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScopeDimension {
    Tenant,
    User,
    Project,
    Agent,
    AgentInstance,
    Task,
    Session,
    Environment,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeBinding {
    tenant: Option<OpaqueId>,
    user: Option<OpaqueId>,
    project: Option<OpaqueId>,
    agent: Option<OpaqueId>,
    agent_instance: Option<OpaqueId>,
    task: Option<OpaqueId>,
    session: Option<OpaqueId>,
    environment: Option<OpaqueId>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequiredDimensions {
    pub tenant: bool,
    pub user: bool,
    pub project: bool,
    pub agent: bool,
    pub agent_instance: bool,
    pub task: bool,
    pub session: bool,
    pub environment: bool,
}

impl RequiredDimensions {
    pub const ENVIRONMENT_DEPENDENT: Self = Self {
        tenant: true,
        environment: true,
        ..Self::NONE
    };

    pub const NONE: Self = Self {
        tenant: false,
        user: false,
        project: false,
        agent: false,
        agent_instance: false,
        task: false,
        session: false,
        environment: false,
    };

    pub const fn environment_dependent() -> Self {
        Self::ENVIRONMENT_DEPENDENT
    }

    fn requires(self, dimension: ScopeDimension) -> bool {
        match dimension {
            ScopeDimension::Tenant => self.tenant,
            ScopeDimension::User => self.user,
            ScopeDimension::Project => self.project,
            ScopeDimension::Agent => self.agent,
            ScopeDimension::AgentInstance => self.agent_instance,
            ScopeDimension::Task => self.task,
            ScopeDimension::Session => self.session,
            ScopeDimension::Environment => self.environment,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeBindingError {
    InvalidValue(ScopeDimension),
    RequiredDimensionMissing(ScopeDimension),
}

impl ScopeBinding {
    pub fn new() -> Self {
        Self::default()
    }

    fn set(
        slot: &mut Option<OpaqueId>,
        value: OpaqueId,
        dimension: ScopeDimension,
    ) -> Result<(), ScopeBindingError> {
        let raw = value.as_str();
        if raw.is_empty()
            || raw.len() > 128
            || raw.trim() != raw
            || raw.chars().any(char::is_whitespace)
            || raw.chars().any(char::is_control)
            || raw.contains('*')
            || raw.contains('?')
        {
            return Err(ScopeBindingError::InvalidValue(dimension));
        }
        *slot = Some(value);
        Ok(())
    }

    pub fn set_tenant(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.tenant, value, ScopeDimension::Tenant)
    }

    pub fn set_user(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.user, value, ScopeDimension::User)
    }

    pub fn set_project(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.project, value, ScopeDimension::Project)
    }

    pub fn set_agent(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.agent, value, ScopeDimension::Agent)
    }

    pub fn set_agent_instance(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(
            &mut self.agent_instance,
            value,
            ScopeDimension::AgentInstance,
        )
    }

    pub fn set_task(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.task, value, ScopeDimension::Task)
    }

    pub fn set_session(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.session, value, ScopeDimension::Session)
    }

    pub fn set_environment(&mut self, value: OpaqueId) -> Result<(), ScopeBindingError> {
        Self::set(&mut self.environment, value, ScopeDimension::Environment)
    }

    fn has(&self, dimension: ScopeDimension) -> bool {
        match dimension {
            ScopeDimension::Tenant => self.tenant.is_some(),
            ScopeDimension::User => self.user.is_some(),
            ScopeDimension::Project => self.project.is_some(),
            ScopeDimension::Agent => self.agent.is_some(),
            ScopeDimension::AgentInstance => self.agent_instance.is_some(),
            ScopeDimension::Task => self.task.is_some(),
            ScopeDimension::Session => self.session.is_some(),
            ScopeDimension::Environment => self.environment.is_some(),
        }
    }
}

pub fn validate_scope_binding(
    binding: &ScopeBinding,
    required: &RequiredDimensions,
) -> Result<(), ScopeBindingError> {
    const DIMENSIONS: [ScopeDimension; 8] = [
        ScopeDimension::Tenant,
        ScopeDimension::User,
        ScopeDimension::Project,
        ScopeDimension::Agent,
        ScopeDimension::AgentInstance,
        ScopeDimension::Task,
        ScopeDimension::Session,
        ScopeDimension::Environment,
    ];

    for dimension in DIMENSIONS {
        if required.requires(dimension) && !binding.has(dimension) {
            return Err(ScopeBindingError::RequiredDimensionMissing(dimension));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).unwrap()
    }

    #[test]
    fn binds_all_eight_dimensions() {
        let mut binding = ScopeBinding::new();
        binding.set_tenant(id("tenant")).unwrap();
        binding.set_user(id("user")).unwrap();
        binding.set_project(id("project")).unwrap();
        binding.set_agent(id("agent")).unwrap();
        binding.set_agent_instance(id("instance")).unwrap();
        binding.set_task(id("task")).unwrap();
        binding.set_session(id("session")).unwrap();
        binding.set_environment(id("environment")).unwrap();

        let required = RequiredDimensions {
            tenant: true,
            user: true,
            project: true,
            agent: true,
            agent_instance: true,
            task: true,
            session: true,
            environment: true,
        };
        assert_eq!(validate_scope_binding(&binding, &required), Ok(()));
    }

    #[test]
    fn missing_required_dimension_fails_closed() {
        let binding = ScopeBinding::new();
        assert_eq!(
            validate_scope_binding(
                &binding,
                &RequiredDimensions {
                    project: true,
                    ..RequiredDimensions::NONE
                }
            ),
            Err(ScopeBindingError::RequiredDimensionMissing(
                ScopeDimension::Project
            ))
        );
    }

    #[test]
    fn environment_dependent_requires_tenant_and_environment() {
        let mut binding = ScopeBinding::new();
        binding.set_tenant(id("tenant")).unwrap();
        assert_eq!(
            validate_scope_binding(&binding, &RequiredDimensions::ENVIRONMENT_DEPENDENT),
            Err(ScopeBindingError::RequiredDimensionMissing(
                ScopeDimension::Environment
            ))
        );
        binding.set_environment(id("prod")).unwrap();
        assert_eq!(
            validate_scope_binding(&binding, &RequiredDimensions::environment_dependent()),
            Ok(())
        );
    }

    #[test]
    fn wildcard_is_rejected() {
        let mut binding = ScopeBinding::new();
        assert_eq!(
            binding.set_user(id("user*")),
            Err(ScopeBindingError::InvalidValue(ScopeDimension::User))
        );
    }

    #[test]
    fn blank_and_whitespace_values_are_rejected() {
        for value in ["", " ", " user", "user "] {
            assert!(OpaqueId::new(value).is_err(), "{value:?} must be rejected");
        }
        let mut binding = ScopeBinding::new();
        assert_eq!(
            binding.set_tenant(id("two words")),
            Err(ScopeBindingError::InvalidValue(ScopeDimension::Tenant))
        );
    }

    #[test]
    fn overlong_values_are_rejected() {
        let mut binding = ScopeBinding::new();
        let value = "x".repeat(129);
        assert_eq!(
            binding.set_agent(id(&value)),
            Err(ScopeBindingError::InvalidValue(ScopeDimension::Agent))
        );
    }
}
