# yj_fastlyCrawlerACL
update ACL lists at fastly with IPs from search engine crawlers like Google, Bing and DuckDuckGo

## Why? 
Because fastly takes money for bot-defense. I excluded regions that are unlikely visiting my webiste due to language constrains, but need to enable legitimate bots from search engines.

## How?
1. create API access token for your account. Grant corresponding privileges
2. note down your *Fastly API token* and your *Fastly service ID*
3. create ACLs on your fastly account (free tier is sufficient) by starting a new CDN provisioning version. You will need to add at least one entry to create a new ACL. Please always use **192.0.2.0/24**. It will be deleted afterwards. I decided that I needed the following access control lists. **Please** stick to the names (or adapt in them the VCL below):
   - google_common_crawlers
   - google_special_crawlers
   - google_user_triggered_fetchers_1
   - google_user_triggered_fetchers_2
   - google_user_triggered_fetchers_google
   - google_user_triggered_agents
   - bing_crawlers
   - duckduckgo_crawlers
     
  (User triggered is longer than the maximum of 100 entries for ACLs at Fastly, therefore we split it)<br/>
  Now, push that to productive. It needs to be pushed once, but after that, ACLs can be updated without chaning the VCL or the config of your CDN at all.<br/>
5. unfortunately, I did not manage to see the IDs of those lists in the dashboard of Fastly, hence I request them via API:
   for this, we need *python3*, *curl*, and *jq*, hence:
```
sudo apt update && sudo apt install python3 curl jq

read -rsp "Fastly API token: " FASTLY_API_TOKEN
[enter your API TOKEN]
export FASTLY_API_TOKEN
export FASTLY_SERVICE_ID="[YOUR_SERVICE_ID]"

ACTIVE_VERSION="$(
  curl --fail-with-body --silent --show-error \
    -H "Fastly-Key: ${FASTLY_API_TOKEN}" \
    -H "Accept: application/json" \
    "https://api.fastly.com/service/${FASTLY_SERVICE_ID}/version" |
  jq -r '.[] | select(.active == true) | .number'
)"
echo "Active version: ${ACTIVE_VERSION}"
```
when the reported number of the active version is correct:
```
curl --fail-with-body --silent --show-error   -H "Fastly-Key: ${FASTLY_API_TOKEN}"   -H "Accept: application/json"   "https://api.fastly.com/service/${FASTLY_SERVICE_ID}/version/${ACTIVE_VERSION}/acl" | jq -r '.[] | [.name, .id] | @tsv'
```
6. note down the IDs of the reported ACLs
7. fill all that into [/etc/fastly-crawler-acl-sync.env](/etc/fastly-crawler-acl-sync.env)
8. set up security for that file:
```
sudo chown root /etc/fastly-crawler-acl-sync.env
sudo chgrp root /etc/fastly-crawler-acl-sync.env
sudo chmod 0600 /etc/fastly-crawler-acl-sync.env
```
10. copy the files [/etc/systemd/system/fastly-crawler-acl-sync.service](/etc/systemd/system/fastly-crawler-acl-sync.service) and [/etc/systemd/system/fastly-crawler-acl-sync.timer](/etc/systemd/system/fastly-crawler-acl-sync.timer) to `/etc/systemd/system`, [/usr/local/lib/fastly-crawler-acl-sync/sync.py](/usr/local/lib/fastly-crawler-acl-sync/sync.py) to `/usr/local/lib/fastly-crawler-acl-sync/`, obviously.
11. make the python script executable:
```sudo chmod a+x /usr/local/lib/fastly-crawler-acl-sync/sync.py```
12. see if everything works: 
```
sudo systemctl enable --now fastly-crawler-acl-sync.service
sudo systemctl enable --now fastly-crawler-acl-sync.timer
sudo systemctl restart fastly-crawler-acl-sync.service
sudo systemctl restart  fastly-crawler-acl-sync.timer
sudo journalctl   -u fastly-crawler-acl-sync.service   --since "1 minute ago"   -l   --no-pager   -o cat
```
13. If the output says that everything would be fine, change to `DRY_RUN=0` in [/etc/fastly-crawler-acl-sync.env](/etc/fastly-crawler-acl-sync.env) to do things for real.
14. You should now see the ACLs populated. Use the ACLs in your VCL sniplets at Fastly, e.g.:
```
#my own variables
declare local var.is_verified_search_crawler BOOL;
set var.is_verified_search_crawler = false;

if (   # Run only at the outermost Fastly edge.
  fastly.ff.visits_this_service == 0
  && req.restarts == 0
) {
  # Never trust a value supplied by the client.
  unset req.http.X-Verified-Search-Crawler;

# ACL because fastly.bot.category.is_search_engine_crawler needs a subscription for bot detection
  if (client.ip ~ google_common_crawlers) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ google_special_crawlers) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ google_user_triggered_fetchers_1) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ google_user_triggered_fetchers_2) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ google_user_triggered_fetchers_google) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ google_user_triggered_agents) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "google";
  } else if (client.ip ~ bing_crawlers) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "bing";
  } else if (client.ip ~ duckduckgo_crawlers) {
    set var.is_verified_search_crawler = true;
    set req.http.X-Verified-Search-Crawler = "duckduckgo";
  }

  [...]
```
