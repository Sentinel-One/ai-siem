# SentinelOne API: Tag Index

120 tags, 843 operations total. Spec: S-26.4.2 build 23, downloaded 2026-12-15.

Read the reference file for the tag(s) relevant to the user's task. Each file lists every endpoint in that group with params, top-level body fields, descriptions, and required permissions. For one operation's full request body, run `scripts/describe_endpoint.py METHOD PATH`.

Asset Inventory GraphQL (`POST /web/api/v2.1/graphql`: counts, coverage, facets, per-asset overview) is not a REST tag; see `references/ASSET_INVENTORY_GRAPHQL.md`. The REST `Inventory *` tags below cover asset listing, actions and export.

| Tag | Ops | File |
|---|---:|---|
| Accounts | 12 | `references/tags/Accounts.md` |
| Activities | 4 | `references/tags/Activities.md` |
| Agent Actions | 37 | `references/tags/Agent_Actions.md` |
| Agent Support Actions | 1 | `references/tags/Agent_Support_Actions.md` |
| Agents | 14 | `references/tags/Agents.md` |
| Agents Repository (Beta) | 3 | `references/tags/Agents_Repository_Beta.md` |
| alerts | 3 | `references/tags/alerts.md` |
| Application Management | 16 | `references/tags/Application_Management.md` |
| Application Management Settings | 2 | `references/tags/Application_Management_Settings.md` |
| Application Risk | 1 | `references/tags/Application_Risk.md` |
| Application Risk (Deprecated) | 2 | `references/tags/Application_Risk_Deprecated.md` |
| Auto Upgrade Policy | 13 | `references/tags/Auto_Upgrade_Policy.md` |
| Cloud Funnel | 8 | `references/tags/Cloud_Funnel.md` |
| Cloud Resources | 2 | `references/tags/Cloud_Resources.md` |
| Config Overrides | 5 | `references/tags/Config_Overrides.md` |
| Custom Detection Rule | 9 | `references/tags/Custom_Detection_Rule.md` |
| Datalake Unified Actions | 4 | `references/tags/Datalake_Unified_Actions.md` |
| Datatables | 8 | `references/tags/Datatables.md` |
| Deep Visibility | 9 | `references/tags/Deep_Visibility.md` (query endpoints deprecated, use Long Running Query) |
| Default Reports | 9 | `references/tags/Default_Reports.md` |
| Device Control | 12 | `references/tags/Device_Control.md` |
| Dynamic tag rules | 5 | `references/tags/Dynamic_tag_rules.md` |
| Exclusion Hits | 2 | `references/tags/Exclusion_Hits.md` |
| Exclusions and Blocklist | 16 | `references/tags/Exclusions_and_Blocklist.md` |
| Exclusions v2.1 | 8 | `references/tags/Exclusions_v2_1.md` |
| Filters | 18 | `references/tags/Filters.md` |
| Firewall Control | 17 | `references/tags/Firewall_Control.md` |
| Forensics | 4 | `references/tags/Forensics.md` |
| Gateways | 3 | `references/tags/Gateways.md` |
| Graph | 3 | `references/tags/Graph.md` |
| Graph Query Builder | 8 | `references/tags/Graph_Query_Builder.md` |
| Graph Query Management | 6 | `references/tags/Graph_Query_Management.md` |
| Groups | 10 | `references/tags/Groups.md` |
| Hashes | 1 | `references/tags/Hashes.md` |
| Hyperautomation | 24 | `references/tags/Hyperautomation.md` |
| Identity AD Service - Actions | 2 | `references/tags/Identity_AD_Service_Actions.md` |
| Identity AD Service - Configuration | 7 | `references/tags/Identity_AD_Service_Configuration.md` |
| Identity AD Service - Connector | 5 | `references/tags/Identity_AD_Service_Connector.md` |
| Identity AD Service - Onboarding | 1 | `references/tags/Identity_AD_Service_Onboarding.md` |
| Identity Policy Service | 12 | `references/tags/Identity_Policy_Service.md` |
| Identity Policy Service - AD EP Data | 4 | `references/tags/Identity_Policy_Service_AD_EP_Data.md` |
| Inventory | 9 | `references/tags/Inventory.md` |
| Inventory Account | 5 | `references/tags/Inventory_Account.md` |
| Inventory Account Filters | 3 | `references/tags/Inventory_Account_Filters.md` |
| Inventory AI ML | 5 | `references/tags/Inventory_AI_ML.md` |
| Inventory AI ML Filters | 3 | `references/tags/Inventory_AI_ML_Filters.md` |
| Inventory Application Integration | 5 | `references/tags/Inventory_Application_Integration.md` |
| Inventory Application Integration Filters | 3 | `references/tags/Inventory_Application_Integration_Filters.md` |
| Inventory Cloud Application | 5 | `references/tags/Inventory_Cloud_Application.md` |
| Inventory Cloud Application Filters | 3 | `references/tags/Inventory_Cloud_Application_Filters.md` |
| Inventory Cloud Surface | 4 | `references/tags/Inventory_Cloud_Surface.md` |
| Inventory Cloud Surface Filters | 3 | `references/tags/Inventory_Cloud_Surface_Filters.md` |
| Inventory Container | 5 | `references/tags/Inventory_Container.md` |
| Inventory Container Filters | 3 | `references/tags/Inventory_Container_Filters.md` |
| Inventory Data Analysis | 5 | `references/tags/Inventory_Data_Analysis.md` |
| Inventory Data Analysis Filters | 3 | `references/tags/Inventory_Data_Analysis_Filters.md` |
| Inventory Data Store | 5 | `references/tags/Inventory_Data_Store.md` |
| Inventory Data Store Filters | 3 | `references/tags/Inventory_Data_Store_Filters.md` |
| Inventory Developer Tool | 5 | `references/tags/Inventory_Developer_Tool.md` |
| Inventory Developer Tool Filters | 3 | `references/tags/Inventory_Developer_Tool_Filters.md` |
| Inventory Device | 5 | `references/tags/Inventory_Device.md` |
| Inventory Device Filters | 3 | `references/tags/Inventory_Device_Filters.md` |
| Inventory Endpoint Surface | 5 | `references/tags/Inventory_Endpoint_Surface.md` |
| Inventory Endpoint Surface Filters | 3 | `references/tags/Inventory_Endpoint_Surface_Filters.md` |
| Inventory Filters | 4 | `references/tags/Inventory_Filters.md` |
| Inventory Function | 5 | `references/tags/Inventory_Function.md` |
| Inventory Function Filters | 3 | `references/tags/Inventory_Function_Filters.md` |
| Inventory Governance | 5 | `references/tags/Inventory_Governance.md` |
| Inventory Governance Filters | 3 | `references/tags/Inventory_Governance_Filters.md` |
| Inventory Identity | 5 | `references/tags/Inventory_Identity.md` |
| Inventory Identity Filters | 3 | `references/tags/Inventory_Identity_Filters.md` |
| Inventory Identity Surface | 4 | `references/tags/Inventory_Identity_Surface.md` |
| Inventory Identity Surface Filters | 3 | `references/tags/Inventory_Identity_Surface_Filters.md` |
| Inventory Network | 5 | `references/tags/Inventory_Network.md` |
| Inventory Network Discovery Surface | 4 | `references/tags/Inventory_Network_Discovery_Surface.md` |
| Inventory Network Discovery Surface Filters | 3 | `references/tags/Inventory_Network_Discovery_Surface_Filters.md` |
| Inventory Network Filters | 3 | `references/tags/Inventory_Network_Filters.md` |
| Inventory Notes | 2 | `references/tags/Inventory_Notes.md` |
| Inventory Server | 5 | `references/tags/Inventory_Server.md` |
| Inventory Server Filters | 3 | `references/tags/Inventory_Server_Filters.md` |
| Inventory Storage | 5 | `references/tags/Inventory_Storage.md` |
| Inventory Storage Filters | 3 | `references/tags/Inventory_Storage_Filters.md` |
| Inventory Tags | 4 | `references/tags/Inventory_Tags.md` |
| Inventory Unified Actions | 3 | `references/tags/Inventory_Unified_Actions.md` |
| Inventory Workstation | 8 | `references/tags/Inventory_Workstation.md` |
| ISPM | 6 | `references/tags/ISPM.md` |
| licenses | 1 | `references/tags/licenses.md` |
| Live Updates | 1 | `references/tags/Live_Updates.md` |
| Locations | 4 | `references/tags/Locations.md` |
| Log Collection | 9 | `references/tags/Log_Collection.md` |
| Long Running Query | 3 | `references/tags/Long_Running_Query.md` |
| marketplace | 9 | `references/tags/marketplace.md` |
| Mobile Integration | 11 | `references/tags/Mobile_Integration.md` |
| Network Discovery | 9 | `references/tags/Network_Discovery.md` |
| Network Discovery Self Enablement | 5 | `references/tags/Network_Discovery_Self_Enablement.md` |
| Network Quarantine Control | 15 | `references/tags/Network_Quarantine_Control.md` |
| overview | 1 | `references/tags/overview.md` |
| Platform Detection Rules | 12 | `references/tags/Platform_Detection_Rules.md` |
| Policies | 8 | `references/tags/Policies.md` |
| RBAC | 6 | `references/tags/RBAC.md` |
| Remote Ops MMS | 13 | `references/tags/Remote_Ops_MMS.md` |
| RemoteOps Forensics | 10 | `references/tags/RemoteOps_Forensics.md` |
| RemoteOps Scripts | 16 | `references/tags/RemoteOps_Scripts.md` |
| Rule Maintenance Windows | 4 | `references/tags/Rule_Maintenance_Windows.md` |
| Saved Searches | 3 | `references/tags/Saved_Searches.md` |
| Sentinel Deploy | 7 | `references/tags/Sentinel_Deploy.md` |
| Service Users | 8 | `references/tags/Service_Users.md` |
| Settings | 27 | `references/tags/Settings.md` |
| Sites | 16 | `references/tags/Sites.md` |
| System | 7 | `references/tags/System.md` |
| Tag Manager | 3 | `references/tags/Tag_Manager.md` |
| Tags | 5 | `references/tags/Tags.md` |
| Tasks | 7 | `references/tags/Tasks.md` |
| Threat Intelligence | 7 | `references/tags/Threat_Intelligence.md` |
| Threat Notes | 4 | `references/tags/Threat_Notes.md` |
| Threats | 23 | `references/tags/Threats.md` |
| Unprotected Endpoints Discovery | 4 | `references/tags/Unprotected_Endpoints_Discovery.md` |
| Updates | 9 | `references/tags/Updates.md` |
| Users | 41 | `references/tags/Users.md` |
| VCS Integration | 20 | `references/tags/VCS_Integration.md` |
