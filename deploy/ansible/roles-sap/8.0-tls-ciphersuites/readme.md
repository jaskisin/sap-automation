# TLS cipher suites (`8.0-tls-ciphersuites`)

This role configures the TLS versions and cipher suites of an SAP system that
was deployed with SDAF:

- The SAP profile parameters `ssl/ciphersuites` (inbound) and
  `ssl/client_ciphersuites` (outbound) of the SAP application servers, the
  ASCS/ERS instances, the SAP Web Dispatcher and the SAP Host Agent.
- The SAP HANA parameters `sslminprotocolversion`, `sslmaxprotocolversion`
  and `sslciphersuites` in the section `communication` of `global.ini`, see
  [SAP HANA values](#sap-hana-values).

The components are restarted to activate the parameters. HTTPS ports are not
configured and not used, see [Validation](#validation).

Any values can be used. The defaults enable TLS 1.3 in addition to TLS 1.2,
other values can for example restrict the system to TLS 1.2, see
[Cipher suite values](#cipher-suite-values).

> [!NOTE]
> SAP Host Agent does not support TLS 1.3. The role configures it without
> TLS 1.3 (TLS 1.2 with the defaults), also when the SAP system and SAP HANA
> use TLS 1.3, see [SAP Host Agent and TLS 1.3](#sap-host-agent-and-tls-13).

The role runs by default, `enable_tls_ciphersuites` is `true` in
`vars/ansible-input-api.yaml`. It is called from
`playbook_08_00_00_post_configuration_actions.yaml`, which runs when
**Post Configuration Actions** is selected in the SAP installation pipeline.
Set `enable_tls_ciphersuites` to `false` to skip the role, the SAP hosts are
then not contacted.

> [!IMPORTANT]
> When parameters are changed, the SAP Host Agent is restarted, then the SAP
> Web Dispatcher instances, the SAP system (`sapcontrol -function StopSystem
> ALL` and `StartSystem ALL`) and SAP HANA (all hosts of a scale-out system)
> are stopped in this order and started in the reverse order, in one downtime
> window. With SAP HANA system replication, the Pacemaker cluster is in
> maintenance mode while SAP HANA is restarted. As the role runs by default,
> run **Post Configuration Actions** in a maintenance window. Otherwise set
> `tls_restart` to `false` and restart the components yourself, or set
> `enable_tls_ciphersuites` to `false`.

## Running the role

Azure DevOps: run the SAP installation pipeline with **Post Configuration
Actions** selected. To change the defaults, add the variables to the
`configuration_settings` of the SAP system (they are written to
`sap-parameters.yaml`):

```terraform
configuration_settings = {
  tls_server_ciphersuites = "545:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH"
  tls_client_ciphersuites = "150:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH"
}
```

Omit `tls_server_ciphersuites` and `tls_client_ciphersuites` to use the
defaults. The other role variables can be set the same way, for example
`tls_restart = "false"`, `tls_include_hana = "false"` or
`enable_tls_ciphersuites = "false"` to skip the role.

Command line, from the folder of the SAP system (the options used by
`configuration_menu.sh`):

```bash
ansible-playbook --inventory-file=<SID>_hosts.yaml --private-key=sshkey \
  --extra-vars="_workspace_directory=$(pwd)" --extra-vars="@sap-parameters.yaml" \
  ~/Azure_SAP_Automated_Deployment/sap-automation/deploy/ansible/playbook_08_00_00_post_configuration_actions.yaml
```

Add `--check --diff` to see the changes of the profiles and of `global.ini`
without changing anything.

## Cipher suite values

`tls_server_ciphersuites` and `tls_client_ciphersuites` are written to the
profiles as they are. A value starts with a number, a sum of flags, followed
by `:` and the cipher suites (and `::` and the elliptic curves). Examples:

| Use case                                                   | `tls_server_ciphersuites`                                | `tls_client_ciphersuites`                                |
| ---------------------------------------------------------- | -------------------------------------------------------- | -------------------------------------------------------- |
| TLS 1.2 and 1.3 inbound, TLS 1.0 to 1.3 outbound (default) | `1569:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH`               | `1174:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH`               |
| TLS 1.2 inbound, TLS 1.0 to 1.2 outbound                   | `545:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH`                | `150:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH`                |
| TLS 1.2 only, AES-GCM, no RSA key exchange                 | `544:eAES_GCM:+eAES128:!kRSA::EC_X25519:EC_P256:EC_HIGH` | `562:eAES_GCM:+eAES128:!kRSA::EC_X25519:EC_P256:EC_HIGH` |

The role evaluates the TLS version flags of the number, all flags are
described in SAP Note 510007, chapter 7. For example `544` (`512 + 32`) only
enables TLS 1.2 and `1568` (`1024 + 512 + 32`) enables TLS 1.2 and TLS 1.3:

| Flag                        | Meaning                                                                               |
| --------------------------- | ------------------------------------------------------------------------------------- |
| `128`, `256`, `512`, `1024` | TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3                                                    |
| `32`                        | Strict protocol version configuration, only the TLS versions of the flags are enabled |

- The SAP kernel and CommonCryptoLib versions and the SAP developer traces
  are only checked when a value enables TLS 1.3.
- SAP Host Agent does not support TLS 1.3, it gets the values without the
  TLS 1.3 flag, see [SAP Host Agent and TLS 1.3](#sap-host-agent-and-tls-13).
- SAP HANA does not use the flags, its TLS versions are derived from the
  flags of `tls_server_ciphersuites`, see [SAP HANA values](#sap-hana-values).

The default values were taken from the SAP Community blog post
[A Leap Forward in Encryption: TLS 1.3 Support in S/4HANA](https://community.sap.com/t5/technology-blog-posts-by-sap/a-leap-forward-in-encryption-tls-1-3-support-in-s-4hana/ba-p/13810881),
which lists them for TLS 1.2 and TLS 1.3 inbound and TLS 1.0 to TLS 1.3
outbound. The blog post could only be read through a search engine excerpt.
SAP documents the values in SAP Notes 510007 and 3346659, verify them against
the notes for your release.

## SAP Host Agent and TLS 1.3

SAP Host Agent does not support TLS 1.3. The role configures it without
TLS 1.3, also when the SAP system and SAP HANA use TLS 1.3. With the
defaults, the SAP Host Agent accepts TLS 1.2 and connects with TLS 1.0 to
TLS 1.2:

| Parameter                 | SAP system (`DEFAULT.PFL`)                 | SAP Host Agent (`host_profile`)           |
| ------------------------- | ------------------------------------------ | ----------------------------------------- |
| `ssl/ciphersuites`        | `1569:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` | `545:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` |
| `ssl/client_ciphersuites` | `1174:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` | `150:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` |

- Unless `tls_host_agent_server_ciphersuites` and
  `tls_host_agent_client_ciphersuites` are set, the values are derived from
  `tls_server_ciphersuites` and `tls_client_ciphersuites`: the TLS 1.3 flag
  (`1024`) is removed, the other flags and the cipher suites are kept. Values
  without the TLS 1.3 flag are used as they are.
- Values that only enable TLS 1.3, for example `1056` (`1024 + 32`), stop the
  role before any change. Set the SAP Host Agent values or
  `tls_include_host_agent: false`.
- The output of the role shows the values in `host_profile` and that TLS 1.3
  is not enabled for the SAP Host Agent.
- `tls_host_agent_server_ciphersuites` and
  `tls_host_agent_client_ciphersuites` are written as they are, the version of
  the SAP Host Agent is not checked. Only enable TLS 1.3 in them when SAP
  supports TLS 1.3 for your SAP Host Agent version.

Sources:

- SAP Help, [SAP Host Agent Change Log](https://help.sap.com/docs/SAP_Host_Agent/8661d17ee5c047a887f686b33e990ede/8337374dc12c4fd6beec4e9eedbec417.html):
  "As of patch level PL052, the SAP Kernel version of SAP Host Agent has been
  increased from 7.21 to 7.22."
- TLS 1.3 requires SAP kernel release 793 or higher (SAP Note 3318423), see
  [Prerequisites](#prerequisites).
- The SAP Host Agent documentation (SAP Host Agent 7.22 PL 070 and higher),
  its SSL configuration and its change log do not mention TLS 1.3.

## SAP HANA values

SAP HANA uses a range of TLS versions instead of flags. The role sets three
parameters in the section `communication` of `global.ini`, the values are
derived from `tls_server_ciphersuites` unless the variables are set:

| Parameter               | Variable                        | Derived value                                                                                                       |
| ----------------------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `sslminprotocolversion` | `tls_hana_min_protocol_version` | The lowest TLS version of the flags                                                                                 |
| `sslmaxprotocolversion` | `tls_hana_max_protocol_version` | With the flag `32` the highest TLS version of the flags, otherwise `TLS13` with the flag `1024` and `TLS12` without |
| `sslciphersuites`       | `tls_hana_ciphersuites`         | The value after the number, for example `PFS:HIGH::EC_X25519:EC_P256:EC_HIGH`                                       |

For example:

| `tls_server_ciphersuites`             | `sslminprotocolversion` | `sslmaxprotocolversion` |
| ------------------------------------- | ----------------------- | ----------------------- |
| `1569:...` (default, TLS 1.2 and 1.3) | `TLS12`                 | `TLS13`                 |
| `545:...` or `544:...` (TLS 1.2)      | `TLS12`                 | `TLS12`                 |
| `150:...` (TLS 1.0 to 1.2)            | `TLS10`                 | `TLS12`                 |
| `1174:...` (TLS 1.0 to 1.3)           | `TLS10`                 | `TLS13`                 |

- SAP HANA 2.0 SPS 03 or higher is required, older versions only accept
  `SSL30` and `TLS10` in `sslminprotocolversion`.
- TLS 1.3 requires SAP HANA 2.0 SPS 07 or higher. A maximum of `TLS13` that
  is derived from the flags is lowered to `TLS12` when an SAP HANA host has
  an older version. `TLS13` in `tls_hana_min_protocol_version` or
  `tls_hana_max_protocol_version` is not lowered, older versions do not meet
  the prerequisites.
- `tls_hana_max_protocol_version` also accepts `MAX`, the highest TLS version
  that SAP HANA supports. The minimum must not be higher than the maximum.
- `sslciphersuites` is always set, set `tls_hana_ciphersuites` to keep other
  cipher suites, for example the SAP HANA default `PFS:HIGH::EC_HIGH:+EC_OPT`
  of SAP HANA 2.0 SPS 07.

Sources:

- SAP Help,
  [Server-Side TLS/SSL Configuration Properties for Internal Communication](https://help.sap.com/docs/SAP_HANA_PLATFORM/b3ee5778bc2e4a089d3299b82ec762a7/d78461eccb78429a9b638bbb5d9bc491.html):
  the parameters are set in the section `communication` of `global.ini`.
- SAP Help,
  [Server-Side TLS/SSL Configuration Properties for External Communication (JDBC/ODBC)](https://help.sap.com/docs/sap_hana_platform/b3ee5778bc2e4a089d3299b82ec762a7/64065bc94ccb4f64bfb544686db23e60.html):
  the values of the parameters, the minimum TLS version must be less than or
  equal to the maximum TLS version. `sslMinProtocolVersion` accepts
  `{SSL30,TLS10}` up to SAP HANA 2.0 SPS 02 and `{SSL30,TLS10,TLS11,TLS12}`
  as of SPS 03.
- SAP Help for SAP HANA 2.0 SPS 07: "TLS1.3 is expected to be rolled out
  during the lifetime of SAP HANA Platform 2.0 SPS 07." The role does not
  check the revision, verify that your revision supports TLS 1.3 or set
  `tls_hana_max_protocol_version` to `TLS12`.

## SAP HANA topologies

The role supports the SAP HANA systems that SDAF deploys:

| SAP HANA                          | SDAF settings                                         | Sites                                                    |
| --------------------------------- | ----------------------------------------------------- | -------------------------------------------------------- |
| One host                          |                                                       | One site with one host                                   |
| System replication                | `database_high_availability`                          | Two sites with one host each                             |
| Scale-out                         | `database_scale_out`                                  | One site with all hosts, for example with a standby host |
| Scale-out with system replication | `database_scale_out` and `database_high_availability` | Two sites with several hosts each                        |

- Every site is a separate SAP HANA system with its own `global.ini`, the
  hosts of a scale-out site share it (`/hana/shared`).
- The first host of every site in the inventory coordinates the site: it
  reads the system replication mode (`hdbnsutil -sr_state`) and the
  scale-out landscape (`landscapeHostConfiguration.py`), changes `global.ini`
  and stops and starts all hosts of the site.
- With system replication, the hosts are assigned to the sites by `site` in
  the inventory when every SAP HANA host has one of two values, SDAF sets
  `SITE1` and `SITE2` for scale-out. Otherwise the hosts are assigned
  alternately (the first, third, ... host to the first site), the way SDAF
  assigns the sites.
- With scale-out and system replication, the system replication status is
  read on the active master name server of the primary site
  (`nameServerActualRole` of `landscapeHostConfiguration.py`, identified by
  `virtual_host` in the inventory), like the SAPHanaSR-ScaleOut resource
  agents do. When the master cannot be identified, the first host of the
  primary site is used.
- The hosts of `<SID>_OBSERVER_DB`, for example the majority maker of a
  scale-out cluster, are not changed.

## Prerequisites

The role checks the prerequisites on every host. When a prerequisite is not
met, a warning is shown and the SAP system (or SAP Web Dispatcher) is not
changed; the other systems are still processed. SAP HANA belongs to the SAP
system: when an SAP HANA prerequisite is not met, neither the SAP system nor
SAP HANA is changed. Set `tls_include_hana` to `false` to change the SAP
system without SAP HANA.

| Prerequisite                        | Details                                                                                                                                                                                                            |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| SAP kernel release 793 or higher    | Only when a value enables TLS 1.3, read with `disp+work -v` (`sapwebdisp -version` for the SAP Web Dispatcher)                                                                                                     |
| CommonCryptoLib 8.5.53 or higher    | Only when a value enables TLS 1.3, read with `sapgenpse`                                                                                                                                                           |
| Linux                               | Windows hosts are skipped                                                                                                                                                                                          |
| `<sid>adm` and `DEFAULT.PFL` exist  | The profiles are read from `/sapmnt/<SID>/profile`                                                                                                                                                                 |
| All SAP instances are running       | `GetSystemInstanceList` is GREEN, `GetProcessList` of the SAP Web Dispatcher returns 3                                                                                                                             |
| All hosts of the system in the run  | Hosts that are unreachable, failed or excluded with `--limit` block the change                                                                                                                                     |
| SAP HANA 2.0 SPS 03 or higher       | Read with `HDB version`, `sslminprotocolversion` accepts `TLS11` and `TLS12` as of SPS 03, TLS 1.3 requires SPS 07 or higher, see [SAP HANA values](#sap-hana-values)                                              |
| `<dbsid>adm` and `global.ini` exist | `/hana/shared/<DBSID>/global/hdb/custom/config/global.ini`, `db_sid` and `db_instance_number` from `sap-parameters.yaml`                                                                                           |
| SAP HANA is running                 | `sapcontrol -function GetProcessList` of the SAP HANA instance returns 3 on every SAP HANA host                                                                                                                    |
| Supported SAP HANA topology         | One host or scale-out, with `database_high_availability` two sites with one primary and one secondary (`hdbnsutil -sr_state`), see [SAP HANA topologies](#sap-hana-topologies)                                     |
| Scale-out landscape ok              | With `database_scale_out`: `landscapeHostConfiguration.py` returns 4 (ok) or 3 (info) on the first host of every site                                                                                              |
| Pacemaker cluster ready             | Before a restart with system replication: the cluster is available and not in maintenance mode, system replication is `ACTIVE` (`systemReplicationStatus.py` on the active master name server of the primary site) |
| Lowercase names in `global.ini`     | Other spellings of the section `communication` or of the parameters would create second entries                                                                                                                    |

The checks that the SAP instances and SAP HANA are running and of the
scale-out landscape are only done when `tls_restart` is `true`. Set
`tls_skip_prerequisite_check` to `true` to skip the SAP kernel and
CommonCryptoLib version checks.

Sources:

- SAP Help, [Configure TLS Attributes](https://help.sap.com/docs/ABAP_PLATFORM_NEW/753088fc00704d0a80e7fbd6803c8adb/d40c862e2c6b4e44b1688df9f110dbb1.html):
  "You can also enable TLS 1.3 in addition to TLS 1.2. Note TLS 1.3 is only
  available in systems with a Kernel release 793 or higher. For more
  information, see SAP note 3318423." and "For more information on the
  possible values (strings) and their purposes, see SAP note 3346659."
- The CommonCryptoLib version is checked because the SAP kernel disables
  TLS 1.3 with older versions, for example (developer trace of a system with
  CommonCryptoLib 8.5.51): `WARNING: current Library version 8.5.51 is not
  supported for TLS 1.3 with SapSSL (min required version=8.5.53). Disabling
  TLS 1.3!`. SAP Help,
  [SAP Cryptographic Library (New)](https://help.sap.com/doc/saphelp_nw74/7.4.16/en-US/7a/0755dc6ef84f76890a77ad6eb13b13/content.htm):
  "It is included in the SAPEXE.SAR delivery. For more information, see SAP
  Note 1848999."
- Other SAP sources mention higher minimum versions for TLS 1.3 (SAP kernel
  793 patch 84 and CommonCryptoLib 8.5.55), check the SAP Notes and set
  `tls_min_ccl_version` if needed. The role does not check the kernel patch.

## What the role changes

**SAP Host Agent**: `ssl/ciphersuites` and `ssl/client_ciphersuites` are set
in `/usr/sap/hostctrl/exe/host_profile` on every host of the system, the
database hosts included, without TLS 1.3 (see
[SAP Host Agent and TLS 1.3](#sap-host-agent-and-tls-13)). Hosts without the
SAP Host Agent are skipped with a warning. This is done first and
independently of the SAP system prerequisites.

The SAP instances are grouped into scopes, a scope is only changed when all
of its hosts meet the prerequisites:

- **SAP system**: the ASCS/ERS, PAS and AAS hosts and the SAP Web Dispatcher
  hosts when the SAP Web Dispatcher uses the SID of the SAP system. The
  profiles in `/sapmnt/<SID>/profile` are changed from the PAS host (or the
  ASCS host when there is no PAS host). An SAP Web Dispatcher with the SID of
  the SAP system on a host with ABAP instances (for example a single server
  deployment) is included when its instance directory `/usr/sap/<SID>/W<nr>`
  exists.
- **SAP Web Dispatcher**: SAP Web Dispatcher hosts with their own SID
  (`web_sid`), the profiles in `/sapmnt/<WEB_SID>/profile` are changed on each
  host.

Hosts are assigned by their `supported_tiers` from the SDAF inventory, so SAP
instances that are installed on the database server or together with other
instances are included.

In each profile directory:

1. `ssl/ciphersuites` and `ssl/client_ciphersuites` are set in `DEFAULT.PFL`,
   or added when they are not there.
2. Instance profiles that already set one of the parameters are updated as
   well. SAP Help,
   [Profile Files and Their Resolution Hierarchy](https://help.sap.com/docs/SAP_NETWEAVER_AS_ABAP_752/b17bd20044a44edb9aa7830ee52ffac3/10840a509ece466ce10000000a423f68.html):
   "If a profile parameter is set in the default profile, it is assigned the
   value defined there only if it is not set in the relevant instance
   profile."

Every change of a profile creates a backup next to the original
(`<profile>.<pid>.<date>@<time>~`), a profile with more than one change has
more than one backup. The output lists the first backup of every changed
profile, it has the content from before the run.

**SAP HANA**: the SAP HANA hosts (the `hana` tier) belong to the SAP system.
The parameters are set as `<dbsid>adm` in the SYSTEM layer,
`/hana/shared/<DBSID>/global/hdb/custom/config/global.ini`, by the first host
of every site (see [SAP HANA topologies](#sap-hana-topologies)), on the
system replication primary first and then on the secondary. Every site has
its own `global.ini`, the SAP HANA documentation for system replication
describes to change the parameters of a secondary directly in its `*.ini`
files. The parameters are added to the section `communication` or updated,
every change creates a backup (`global.ini.<pid>.<date>@<time>~`) and the
output lists the first backup of every site.

## Activation

The components are only restarted when a profile or `global.ini` was changed
(or with `tls_force_restart`). The SAP Host Agent is restarted first, then the
other components in one downtime window: the SAP Web Dispatcher instances,
the SAP system and SAP HANA are stopped in this order and started in the
reverse order.

- **SAP Host Agent**: `saphostexec -restart`, one host at a time and before
  the SAP system. When the restart fails, the host fails and its SAP system is
  not changed.
- **SAP Web Dispatcher**: `sapcontrol -function StopWait` at the start and
  `StartWait` at the end of the window, all instances at the same time, also
  when only the SAP Web Dispatcher was changed. An instance with the SID of
  the SAP system is stopped before `StopSystem ALL`; when `StartSystem ALL`
  already started it, `StartWait` finds it running.
- **SAP system**: `sapcontrol -function StopSystem ALL` and wait until all
  instances are GRAY; after SAP HANA, `StartSystem ALL` and wait until all
  instances are GREEN (`tls_restart_timeout`). When the stop or the start
  fails, the role runs `StartSystem ALL` again; after a failed stop, SAP HANA
  is not restarted. The SAP system is also stopped when only `global.ini` was
  changed. For a highly available ASCS/ERS, the cluster is informed by the
  SAP HA connector (`service/halib`) that SDAF configures in
  `5.6-scsers-pacemaker`.
- **SAP HANA**: `sapcontrol -function StopSystem HDB` and `StartSystem HDB`
  as `<dbsid>adm` on the first host of a site, they stop and start all hosts
  of the site. The role waits until all SAP HANA instances of
  `GetSystemInstanceList` are GRAY or GREEN (`tls_restart_timeout`). With
  scale-out, it then waits until `landscapeHostConfiguration.py` returns 4
  (ok) or 3 (info) on every site, the services of all hosts have their roles
  again. With system replication:
  1. The Pacemaker cluster is put into maintenance mode
     (`crm_attribute --type crm_config --name maintenance-mode --update true`)
     so that it does not react to the restart.
  2. The secondary site is stopped, then the primary site. The primary site
     is started, then the secondary site.
  3. The role waits until system replication is `ACTIVE`
     (`tls_restart_timeout`), refreshes the cluster resources
     (`crm_resource --refresh`) and ends the maintenance mode. With
     scale-out, the status is read on the active master name server of the
     primary site after the restart, it can be on another host than before.

  When the restart fails, the role starts SAP HANA again (the secondary site
  only when the primary site is running). The maintenance mode is not ended,
  the error shows how to end it once system replication is `ACTIVE`. When SAP
  HANA is not running, the SAP system is not started again.

After a failure the role continues, so that every stopped component is started
again, and fails at the end with all errors and the list of the backups. The
SAP Web Dispatcher instances are always started again.

With `tls_restart: false` the parameters become active with the next
restart of the components. When SAP HANA is not restarted, the changed
`global.ini` files are reloaded with `hdbnsutil -reconfig` on all hosts of
the changed sites (a failure is only a warning), parameters that require a
restart become active with the next restart of SAP HANA.

## Validation

The role does not configure HTTPS ports and does not connect to them, SDAF
only configures HTTPS for the SAP Web Dispatcher (`443<nr>`) and not for the
SAP application servers and the SAP Host Agent of the systems it deploys. The
negotiated TLS version is therefore not checked.

When a value enables TLS 1.3, the developer traces (`dev_disp`, `dev_icm`,
`dev_ms`, `dev_webdisp`, `dev_w0`) are searched for `Disabling TLS 1.3` after
the restart, or when the parameters were already set. An entry fails the play
(`tls_fail_on_validation_error`). The SAP Host Agent is not validated.

Once HTTPS is configured, check the TLS version with
`openssl s_client -connect <host>:<port> -brief`, add `-tls1_3` to only allow
TLS 1.3.

SAP HANA is not validated by the role. Check the parameters with SQL, for
example in the system database:

```sql
SELECT HOST, LAYER_NAME, KEY, VALUE FROM M_INIFILE_CONTENTS
 WHERE FILE_NAME = 'global.ini' AND SECTION = 'communication'
   AND KEY IN ('sslminprotocolversion', 'sslmaxprotocolversion',
               'sslciphersuites');
```

## Variables

| Variable                             | Default                                    | Description                                                                                          |
| ------------------------------------ | ------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `enable_tls_ciphersuites`            | `true`                                     | Run the role (`vars/ansible-input-api.yaml`)                                                         |
| `tls_server_ciphersuites`            | `1569:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` | Value of `ssl/ciphersuites` (inbound)                                                                |
| `tls_client_ciphersuites`            | `1174:PFS:HIGH::EC_X25519:EC_P256:EC_HIGH` | Value of `ssl/client_ciphersuites` (outbound)                                                        |
| `tls_min_kernel_release`             | `793`                                      | Minimum SAP kernel release for TLS 1.3                                                               |
| `tls_min_ccl_version`                | `8.5.53`                                   | Minimum CommonCryptoLib version for TLS 1.3                                                          |
| `tls_skip_prerequisite_check`        | `false`                                    | Skip the SAP kernel and CommonCryptoLib version checks                                               |
| `tls_include_web_dispatcher`         | `true`                                     | Include the SAP Web Dispatcher instances                                                             |
| `tls_include_host_agent`             | `true`                                     | Include the SAP Host Agent on all hosts                                                              |
| `tls_host_agent_server_ciphersuites` | `""`                                       | Value of `ssl/ciphersuites` for the SAP Host Agent, empty: derived without TLS 1.3                   |
| `tls_host_agent_client_ciphersuites` | `""`                                       | Value of `ssl/client_ciphersuites` for the SAP Host Agent, empty: derived without TLS 1.3            |
| `tls_include_hana`                   | `true`                                     | Include SAP HANA (`global.ini` on the SAP HANA hosts)                                                |
| `tls_hana_min_protocol_version`      | `""`                                       | Value of `sslminprotocolversion`, empty: derived                                                     |
| `tls_hana_max_protocol_version`      | `""`                                       | Value of `sslmaxprotocolversion`, empty: derived                                                     |
| `tls_hana_ciphersuites`              | `""`                                       | Value of `sslciphersuites`, empty: derived                                                           |
| `tls_restart`                        | `true`                                     | Restart the components when the parameters were changed                                              |
| `tls_force_restart`                  | `false`                                    | Restart the components even when the parameters were not changed                                     |
| `tls_restart_timeout`                | `1800`                                     | Seconds to wait for each stop and start, the cluster, the scale-out landscape and system replication |
| `tls_restart_poll_interval`          | `30`                                       | Seconds between the status checks                                                                    |
| `tls_fail_on_validation_error`       | `true`                                     | Fail when the SAP kernel disabled TLS 1.3 (developer traces)                                         |

## Limitations

- Databases other than SAP HANA are not changed, only the SAP Host Agent on
  their hosts.
- The SAP HANA parameters are set in the SYSTEM layer. Values in the HOST or
  DATABASE layer take precedence and are not changed.
- `sslenforce`, the SAP HANA certificates and the encryption of system
  replication (`[system_replication_communication]`) are not changed.
- The current SAP Help page lists `TLS13` only for `sslMaxProtocolVersion`,
  verify that your SAP HANA revision supports it before setting
  `tls_hana_min_protocol_version` to `TLS13`.
- Test the role in a non-production system first, in particular the restart
  of SAP HANA with system replication and the Pacemaker cluster and of SAP
  HANA scale-out.
- SAP Host Agent does not support TLS 1.3, see
  [SAP Host Agent and TLS 1.3](#sap-host-agent-and-tls-13).
- The SAP Host Agent is also used by cluster resource agents (for example
  SAPHanaTopology), set `tls_include_host_agent: false` to not restart it.
- Windows and `MULTI_SIDS` deployments are not supported.
- An SAP Web Dispatcher with its own SID that is installed on a host with
  ABAP instances (ASCS, PAS, AAS or a single server) is not changed, a warning
  is shown when the host has the `web` tier.
- When the SAP Web Dispatcher uses the SID of the SAP system, the profile
  parameters in `DEFAULT.PFL` also apply to it with
  `tls_include_web_dispatcher: false`.
- The version checks parse the output of `disp+work -v`, `sapwebdisp -version`
  and `sapgenpse`. When a version cannot be determined, the system is not
  changed.

## Rollback

Restore the profile and `host_profile` backups that are listed in the output,
restart the SAP instances and run `/usr/sap/hostctrl/exe/saphostexec -restart`.
For SAP HANA, restore the `global.ini` backups that are listed in the output
(one per site) as `<dbsid>adm` and restart SAP HANA, with system replication
in the maintenance mode of the Pacemaker cluster as described in
[Activation](#activation).
