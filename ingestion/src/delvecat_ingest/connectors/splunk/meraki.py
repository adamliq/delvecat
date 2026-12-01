"""The inputs of the Cisco Meraki add-on (Splunk_TA_cisco_meraki), from its API reference:
the sourcetype each writes, its default interval, the Meraki API operation and the OAuth
scopes it needs, and the add-on version that brought it. Its inputs do not name their
sourcetype in inputs.conf (the add-on's code sets it), so the catalog takes it from here.
Configuration endpoints (webhook set-up, HEC token management) write no data: no sourcetype.
"""

from __future__ import annotations

import re
from typing import NamedTuple

APP = "Splunk_TA_cisco_meraki"


class MerakiInput(NamedTuple):
    title: str
    sourcetype: str | None
    interval: str
    group: str
    operation: str
    ta_version: str
    scopes: list[str]


INPUTS: list[MerakiInput] = [
    MerakiInput(
        "Access Points",
        "meraki:accesspoints",
        "daily",
        "Wireless",
        "getNetworkEvents",
        "2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Air Marshal",
        "meraki:airmarshal",
        "daily",
        "Wireless",
        "getNetworkWirelessAirMarshal",
        "2",
        ["wireless:config:read"],
    ),
    MerakiInput(
        "Audit",
        "meraki:audit",
        "daily",
        "Organization",
        "getOrganizationConfigurationChanges",
        "2",
        ["dashboard:general:config:read"],
    ),
    MerakiInput(
        "Cameras",
        "meraki:cameras",
        "daily",
        "Camera",
        "getNetworkEvents",
        "2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Organization Networks",
        "meraki:organizationsnetworks",
        "daily",
        "Organization",
        "getOrganizationNetworks",
        "2",
        ["dashboard:general:config:read"],
    ),
    MerakiInput(
        "Organization Security",
        "meraki:organizationsecurity",
        "6 minutes",
        "Organization",
        "getOrganizationSecurityEvents",
        "2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Organizations",
        "meraki:organizations",
        "daily",
        "Organization",
        "getOrganizations",
        "2",
        [],
    ),
    MerakiInput(
        "Security Appliances",
        "meraki:securityappliances",
        "6 minutes",
        "Appliance",
        "getNetworkEvents",
        "2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Switches",
        "meraki:switches",
        "daily",
        "Switch",
        "getNetworkEvents",
        "2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "API Requests History",
        "meraki:apirequestshistory",
        "daily",
        "API",
        "getOrganizationApiRequests",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "API Requests Overview",
        "meraki:apirequestsoverview",
        "daily",
        "API",
        "getOrganizationApiRequestsOverview",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "API Requests Response Codes",
        "meraki:apirequestsresponsecodes",
        "daily",
        "API",
        "getOrganizationApiRequestsOverviewResponseCodesByInterval",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Appliance VPN Stats",
        "meraki:appliancesdwanstatistics",
        "daily",
        "Appliance",
        "getOrganizationApplianceVpnStats",
        "3",
        ["sdwan:telemetry:read"],
    ),
    MerakiInput(
        "Appliance VPN Statuses",
        "meraki:appliancesdwanstatuses",
        "daily",
        "Appliance",
        "getOrganizationApplianceVpnStatuses",
        "3",
        ["sdwan:telemetry:read"],
    ),
    MerakiInput(
        "Assurance Alerts",
        "meraki:assurancealerts",
        "1 hour",
        "Assurance",
        "getOrganizationAssuranceAlerts",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Device Availabilities Change History",
        "meraki:devicesavailabilitieschangehistory",
        "1 hour",
        "Platform / Devices",
        "getOrganizationDevicesAvailabilitiesChangeHistory",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Device Uplink Addresses by Device",
        "meraki:devicesuplinksaddressesbydevice",
        "daily",
        "Platform / Devices",
        "getOrganizationDevicesUplinksAddressesByDevice",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Firmware Upgrades",
        "meraki:firmwareupgrades",
        "daily",
        "Organization",
        "getOrganizationFirmwareUpgrades",
        "3",
        ["dashboard:general:config:read"],
    ),
    MerakiInput(
        "Licenses Coterm Licenses",
        "meraki:licensescotermlicenses",
        "daily",
        "Licensing",
        "getOrganizationLicensingCotermLicenses",
        "3",
        ["dashboard:licensing:config:read"],
    ),
    MerakiInput(
        "Licenses Overview",
        "meraki:licensesoverview",
        "daily",
        "Licensing",
        "getOrganizationLicensesOverview",
        "3",
        ["dashboard:licensing:config:read"],
    ),
    MerakiInput(
        "Licenses Subscription Entitlements",
        "meraki:licensessubscriptionentitlements",
        "daily",
        "Licensing",
        "getAdministeredLicensingSubscriptionEntitlements",
        "3",
        ["dashboard:licensing:config:read"],
    ),
    MerakiInput(
        "Licenses Subscriptions",
        "meraki:licensessubscriptions",
        "daily",
        "Licensing",
        "getAdministeredLicensingSubscriptionSubscriptions",
        "3",
        ["dashboard:licensing:config:read"],
    ),
    MerakiInput(
        "Sensor Readings History",
        "meraki:sensorreadingshistory",
        "daily",
        "Sensor",
        "getOrganizationSensorReadingsHistory",
        "3",
        ["sensor:telemetry:read"],
    ),
    MerakiInput(
        "Summary Appliances Top by Utilization",
        "meraki:summarytopappliancesbyutilization",
        "daily",
        "Summary",
        "getOrganizationSummaryTopAppliancesByUtilization",
        "3",
        ["sdwan:telemetry:read"],
    ),
    MerakiInput(
        "Summary Top Clients by Usage",
        "meraki:summarytopclientsbyusage",
        "daily",
        "Summary",
        "getOrganizationSummaryTopClientsByUsage",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Summary Top Devices by Usage",
        "meraki:summarytopdevicesbyusage",
        "daily",
        "Summary",
        "getOrganizationSummaryTopDevicesByUsage",
        "3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Summary Top Switches by Energy Usage",
        "meraki:summarytopswitchesbyenergyusage",
        "daily",
        "Summary",
        "getOrganizationSummaryTopSwitchesByEnergyUsage",
        "3",
        ["switch:telemetry:read"],
    ),
    MerakiInput(
        "Switch Ports Overview",
        "meraki:switchportsoverview",
        "daily",
        "Switch",
        "getOrganizationSwitchPortsOverview",
        "3",
        ["switch:telemetry:read"],
    ),
    MerakiInput(
        "Wireless Devices Ethernet Statuses",
        "meraki:wirelessdevicesethernetstatuses",
        "daily",
        "Wireless",
        "getOrganizationWirelessDevicesEthernetStatuses",
        "3",
        ["wireless:telemetry:read"],
    ),
    MerakiInput(
        "Wireless Packet Loss by Device",
        "meraki:wirelessdevicespacketlossbydevice",
        "daily",
        "Wireless",
        "getOrganizationWirelessDevicesPacketLossByDevice",
        "3",
        ["wireless:telemetry:read"],
    ),
    MerakiInput(
        "Devices",
        "meraki:devices",
        "daily",
        "Platform / Devices",
        "getOrganizationDevices",
        "3.2",
        ["dashboard:general:config:read"],
    ),
    MerakiInput(
        "HEC Token Management", None, "N/A (configuration)", "Webhooks", "Splunk HEC API", "3.2", []
    ),
    MerakiInput(
        "Network ID Lookup",
        None,
        "N/A (configuration)",
        "Configuration",
        "getOrganizationNetworks",
        "3.2",
        ["dashboard:general:config:read"],
    ),
    MerakiInput(
        "Power Modules Statuses by Device",
        "meraki:powermodulesstatusesbydevice",
        "1 hour",
        "Platform / Devices",
        "getOrganizationDevicesPowerModulesStatusesByDevice",
        "3.2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Switch Ports by Switch",
        "meraki:switchportsbyswitch",
        "daily",
        "Switch",
        "getOrganizationSwitchPortsBySwitch",
        "3.2",
        ["switch:config:read"],
    ),
    MerakiInput(
        "Switch Ports Transceivers Readings History by Switch",
        "meraki:portstransceiversreadingshistorybyswitch",
        "daily",
        "Switch",
        "getOrganizationSwitchPortsTransceiversReadingsHistoryBySwitch",
        "3.2",
        ["switch:telemetry:read"],
    ),
    MerakiInput(
        "Switch Power History",
        "meraki:summaryswitchpowerhistory",
        "daily",
        "Switch",
        "getOrganizationSummarySwitchPowerHistory",
        "3.2",
        ["switch:telemetry:read"],
    ),
    MerakiInput(
        "Webhook",
        "meraki:webhook",
        "N/A (receiver)",
        "Webhooks",
        "Webhook Receiver Endpoint",
        "3.2",
        [],
    ),
    MerakiInput(
        "Webhook HTTP Server - Create",
        None,
        "N/A (configuration)",
        "Webhooks",
        "createOrganizationWebhooksHttpServer",
        "3.2",
        [],
    ),
    MerakiInput(
        "Webhook HTTP Server - Delete",
        None,
        "N/A (configuration)",
        "Webhooks",
        "deleteOrganizationWebhooksHttpServer",
        "3.2",
        [],
    ),
    MerakiInput(
        "Webhook Logs",
        "meraki:webhooklogs:api",
        "1 hour",
        "Webhooks",
        "getOrganizationWebhooksLogs",
        "3.2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Webhook Payload Template - Create",
        None,
        "N/A (configuration)",
        "Webhooks",
        "createOrganizationWebhooksPayloadTemplate",
        "3.2",
        ["dashboard:general:telemetry:write"],
    ),
    MerakiInput(
        "Webhook Payload Template - Delete",
        None,
        "N/A (configuration)",
        "Webhooks",
        "deleteOrganizationWebhooksPayloadTemplate",
        "3.2",
        ["dashboard:general:telemetry:write"],
    ),
    MerakiInput(
        "Webhook Payload Template - List",
        None,
        "N/A (configuration)",
        "Webhooks",
        "getOrganizationWebhooksPayloadTemplates",
        "3.2",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Webhook Testing",
        None,
        "N/A (configuration)",
        "Webhooks",
        "createOrganizationWebhooksWebhookTest",
        "3.2",
        [],
    ),
    MerakiInput(
        "Wireless Controller Availabilities Change History",
        "meraki:wirelesscontrolleravailabilitieschangehistory",
        "daily",
        "Wireless Controller",
        "getOrganizationWirelessControllerAvailabilitiesChangeHistory",
        "3.2",
        ["wireless:telemetry:read"],
    ),
    MerakiInput(
        "Wireless Controller Devices Interfaces Packets Overview by Device",
        "meraki:wirelesscontrollerdevicesinterfacespacketsoverviewbydevice",
        "daily",
        "Wireless Controller",
        "getOrganizationWirelessControllerDevicesInterfacesPacketsOverviewByDevice",
        "3.2",
        ["wireless:telemetry:read"],
    ),
    MerakiInput(
        "Wireless Controller Devices Interfaces Usage History by Interval",
        "meraki:wirelesscontrollerdevicesinterfacesusagehistorybyinterval",
        "daily",
        "Wireless Controller",
        "getOrganizationWirelessControllerDevicesInterfacesUsageHistoryByInterval",
        "3.2",
        ["wireless:telemetry:read"],
    ),
    MerakiInput(
        "Wireless Devices Wireless Controllers by Device",
        "meraki:wirelessdeviceswirelesscontrollersbydevice",
        "daily",
        "Wireless Controller",
        "getOrganizationWirelessDevicesWirelessControllersByDevice",
        "3.2",
        ["wireless:config:read"],
    ),
    MerakiInput(
        "Devices Availabilities",
        "meraki:devicesavailabilities",
        "daily",
        "Platform / Devices",
        "getOrganizationDevicesAvailabilities",
        "3.3",
        ["dashboard:general:telemetry:read"],
    ),
    MerakiInput(
        "Devices Uplinks Loss and Latency",
        "meraki:devicesuplinkslossandlatency",
        "daily",
        "Platform / Devices",
        "getOrganizationDevicesUplinksLossAndLatency",
        "3.3",
        ["dashboard:general:telemetry:read"],
    ),
]

_norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731


def _keys(i: MerakiInput) -> set[str]:
    out = {_norm(i.title)}
    if i.sourcetype:
        # meraki:accesspoints, meraki:webhooklogs:api -> accesspoints, webhooklogs
        out.add(_norm(i.sourcetype.split(":")[1]))
    return out


_BY_KEY: dict[str, MerakiInput] = {}
for _i in INPUTS:
    for _k in _keys(_i):
        _BY_KEY.setdefault(_k, _i)


def meraki_input(scheme: str, title: str | None = None) -> MerakiInput | None:
    """The reference entry for an input of the add-on, by its kind (cisco_meraki_<x>,
    meraki_<x>) or its title (Access Points)."""
    for cand in (scheme, title or ""):
        k = _norm(re.sub(r"^(splunk_ta_)?(cisco_)?meraki_?", "", cand, flags=re.I))
        if k and k in _BY_KEY:
            return _BY_KEY[k]
    return None
