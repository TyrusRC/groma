package checks

// SourceSNMP marks an Observation identified from a network device's SNMP
// system group (sysDescr/sysObjectID) via internal/devices. Like a banner,
// it is a remote, agent-reported identity: the version is what the device
// says it runs.
const SourceSNMP = "snmp"
