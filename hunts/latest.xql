// Maghreb Threat Watch hunt | generated 2026-12-27
// 13 lookalike/phishing domains (medium and high, rolling 30 days)
// Finds endpoints that resolved or connected to any of them, subdomains included.
// Source: https://github.com/Raynskhiri/maghreb-threat-watch
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.NETWORK
| filter dns_query_name ~= "(^|[.])(?:cabank[.]xyz|cbao-attijariwafa[.]com|281a72[.]lol|bnkofafrica-ma[.]online|btk88login[.]lol|walletedinar[.]com[.]tn|trip--81at[.]ru|bonus-cih[.]click|payment-iam[.]click|bankofafricaentreprise[.]org|bankofafricaentreprises[.]africa|m8147[.]vip|wifak-agency[.]com)$"
      or action_external_hostname ~= "(^|[.])(?:cabank[.]xyz|cbao-attijariwafa[.]com|281a72[.]lol|bnkofafrica-ma[.]online|btk88login[.]lol|walletedinar[.]com[.]tn|trip--81at[.]ru|bonus-cih[.]click|payment-iam[.]click|bankofafricaentreprise[.]org|bankofafricaentreprises[.]africa|m8147[.]vip|wifak-agency[.]com)$"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name,
         dns_query_name, action_external_hostname, action_remote_ip
| sort desc _time
