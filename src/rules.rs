use std::collections::HashMap;
use hickory_proto::rr::{Name, RecordType};
use anyhow::Result;

#[derive(Debug, Clone)]
pub enum HijackResponse {
    A(std::net::Ipv4Addr),
    AAAA(std::net::Ipv6Addr),
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
}

#[derive(Debug, Clone)]
pub struct HijackRule {
    pub domain: Name,
    pub response: HijackResponse,
}

pub struct RuleMatcher {
    exact_rules: HashMap<Name, HijackRule>,
    wildcard_rules: Vec<HijackRule>,
}

impl RuleMatcher {
    pub fn new() -> Self {
        Self {
            exact_rules: HashMap::new(),
            wildcard_rules: Vec::new(),
        }
    }

    pub fn add_rule(&mut self, rule: HijackRule) {
        let domain_str = rule.domain.to_ascii();
        if domain_str.contains('*') {
            self.wildcard_rules.push(rule);
        } else {
            self.exact_rules.insert(rule.domain.clone(), rule);
        }
    }

    pub fn find_rule(&self, qname: &Name, qtype: RecordType) -> Option<&HijackRule> {
        // First check exact matches
        if let Some(rule) = self.exact_rules.get(qname) {
            if self.is_response_compatible(qtype, &rule.response) {
                return Some(rule);
            }
        }

        // Then check wildcard rules
        for rule in &self.wildcard_rules {
            if self.is_wildcard_match(qname, &rule.domain) &&
               self.is_response_compatible(qtype, &rule.response) {
                return Some(rule);
            }
        }

        None
    }

    fn is_response_compatible(&self, query_type: RecordType, response: &HijackResponse) -> bool {
        match response {
            HijackResponse::A(_) => query_type == RecordType::A,
            HijackResponse::AAAA(_) => query_type == RecordType::AAAA,
            HijackResponse::SRV { .. } => query_type == RecordType::SRV,
        }
    }

    fn is_wildcard_match(&self, qname: &Name, wildcard_domain: &Name) -> bool {
        // For wildcard domains like "*.example.com", we want to match any subdomain
        // Simply check if qname ends with the base domain after removing the wildcard
        let wildcard_str = wildcard_domain.to_ascii();
        if wildcard_str.starts_with("*.") {
            let base_domain = &wildcard_str[2..]; // Remove "*."
            let qname_str = qname.to_ascii();
            qname_str.ends_with(base_domain) && qname_str != base_domain
        } else {
            false
        }
    }

    pub fn get_rules() -> Result<RuleMatcher> {
        let mut matcher = RuleMatcher::new();

        // Example rules - in production, these would come from config
        matcher.add_rule(HijackRule {
            domain: Name::parse("example.com.", None).unwrap(),
            response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        });

        matcher.add_rule(HijackRule {
            domain: Name::parse("*.example.com.", None).unwrap(),
            response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        });

        matcher.add_rule(HijackRule {
            domain: Name::parse("ipv6.example.com.", None).unwrap(),
            response: HijackResponse::AAAA(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
        });

        matcher.add_rule(HijackRule {
            domain: Name::parse("_http._tcp.proxy.", None).unwrap(),
            response: HijackResponse::SRV {
                priority: 0,
                weight: 0,
                port: 8080,
                target: "localproxy.".to_string(),
            },
        });

        Ok(matcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_match() {
        let mut matcher = RuleMatcher::new();
        matcher.add_rule(HijackRule {
            domain: Name::parse("example.com.", None).unwrap(),
            response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        });

        assert!(matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::A).is_some());
        assert!(matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::AAAA).is_none());
    }

    #[test]
    fn test_wildcard_match() {
        let mut matcher = RuleMatcher::new();
        matcher.add_rule(HijackRule {
            domain: Name::parse("*.example.com.", None).unwrap(),
            response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        });

        assert!(matcher.find_rule(&Name::parse("www.example.com.", None).unwrap(), RecordType::A).is_some());
        assert!(matcher.find_rule(&Name::parse("sub.www.example.com.", None).unwrap(), RecordType::A).is_some());
        assert!(matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::A).is_none()); // Not subdomain
    }

    #[test]
    fn test_type_compatibility() {
        let mut matcher = RuleMatcher::new();
        matcher.add_rule(HijackRule {
            domain: Name::parse("example.com.", None).unwrap(),
            response: HijackResponse::AAAA(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
        });

        assert!(matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::AAAA).is_some());
        assert!(matcher.find_rule(&Name::parse("example.com.", None).unwrap(), RecordType::A).is_none());
    }
}