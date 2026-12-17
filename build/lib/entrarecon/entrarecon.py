import argparse
import requests
import re
import sys
import socket
import smtplib
import dns.resolver

import entrarecon


def bold(text):
    return f"\033[1m{str(text)}\033[0m"

class EntraRecon:
    def __init__(self, domain):
        self.domain = domain
        self.domains = []
        self.tenantbrand = None
        self.tenantname = None
        self.tenantid = None
        self.tenantregion = None
        self.cloudsync = False
        self.desktopsso = False
        self.allazureservices = { # from https://github.com/NetSPI/MicroBurst/blob/1990ea38d13876cc282c5863a2ff4bcfc88a20c0/Misc/Invoke-EnumerateAzureSubDomains.ps1#L77
            "onmicrosoft.com": "Microsoft Hosted Domain",
            "scm.azurewebsites.net": "App Services - Management",
            "azurewebsites.net": "App Services",
            "p.azurewebsites.net": "App Services",
            "cloudapp.net": "App Services",
            "file.core.windows.net": "Storage Accounts - Files",
            "blob.core.windows.net": "Storage Accounts - Blobs",
            "queue.core.windows.net": "Storage Accounts - Queues",
            "table.core.windows.net": "Storage Accounts - Tables",
            "mail.protection.outlook.com": "Email",
            "sharepoint.com": "SharePoint",
            "redis.cache.windows.net": "Databases - Redis",
            "documents.azure.com": "Databases - Cosmos DB",
            "database.windows.net": "Databases - MSSQL",
            "vault.azure.net": "Key Vaults",
            "azureedge.net": "CDN",
            "search.windows.net": "Search Appliance",
            "azure-api.net": "API Services",
            "azurecr.io": "Azure Container Registry",
            "eastus.cloudapp.azure.com": "East US Virtual Machines",
            "eastus2.cloudapp.azure.com": "East US 2 Virtual Machines",
            "westus.cloudapp.azure.com": "West US Virtual Machines",
            "westus2.cloudapp.azure.com": "West US 2 Virtual Machines",
            "westus3.cloudapp.azure.com": "West US 3 Virtual Machines",
            "centralus.cloudapp.azure.com": "Central US Virtual Machines",
            "northcentralus.cloudapp.azure.com": "North Central US Virtual Machines",
            "southcentralus.cloudapp.azure.com": "South Central US Virtual Machines",
            "westcentralus.cloudapp.azure.com": "West Central US Virtual Machines",
            "northeurope.cloudapp.azure.com": "North Europe (Ireland) Virtual Machines",
            "westeurope.cloudapp.azure.com": "West Europe (Netherlands) Virtual Machines",
            "uksouth.cloudapp.azure.com": "United Kingdom South Virtual Machines",
            "ukwest.cloudapp.azure.com": "United Kingdom West Virtual Machines",
            "francecentral.cloudapp.azure.com": "France Central Virtual Machines",
            "germanywestcentral.cloudapp.azure.com": "Germany West Central Virtual Machines",
            "italynorth.cloudapp.azure.com": "Italy North Virtual Machines",
            "norwayeast.cloudapp.azure.com": "Norway East Virtual Machines",
            "polandcentral.cloudapp.azure.com": "Poland Central Virtual Machines",
            "spaincentral.cloudapp.azure.com": "Spain Central Virtual Machines",
            "swedencentral.cloudapp.azure.com": "Sweden Central Virtual Machines",
            "switzerlandnorth.cloudapp.azure.com": "Switzerland North Virtual Machines",
            "australiaeast.cloudapp.azure.com": "Australia East Virtual Machines",
            "australiacentral.cloudapp.azure.com": "Australia Central Virtual Machines",
            "australiasoutheast.cloudapp.azure.com": "Australia Southeast Virtual Machines",
            "centralindia.cloudapp.azure.com": "Central India Virtual Machines",
            "southindia.cloudapp.azure.com": "South India Virtual Machines",
            "japaneast.cloudapp.azure.com": "Japan East Virtual Machines",
            "japanwest.cloudapp.azure.com": "Japan West Virtual Machines",
            "koreacentral.cloudapp.azure.com": "Korea Central Virtual Machines",
            "koreasouth.cloudapp.azure.com": "Korea South Virtual Machines",
            "eastasia.cloudapp.azure.com": "East Asia (Hong Kong) Virtual Machines",
            "southeastasia.cloudapp.azure.com": "Southeast Asia (Singapore) Virtual Machines",
            "newzealandnorth.cloudapp.azure.com": "New Zealand North Virtual Machines",
            "canadacentral.cloudapp.azure.com": "Canada Central Virtual Machines",
            "canadaeast.cloudapp.azure.com": "Canada East Virtual Machines",
            "uaenorth.cloudapp.azure.com": "UAE North Virtual Machines",
            "qatarcentral.cloudapp.azure.com": "Qatar Central Virtual Machines",
            "israelcentral.cloudapp.azure.com": "Israel Central Virtual Machines",
            "southafricanorth.cloudapp.azure.com": "South Africa North Virtual Machines",
            "mexicocentral.cloudapp.azure.com": "Mexico Central Virtual Machines",
            "brazilsouth.cloudapp.azure.com": "Brazil South Virtual Machines",
        }
        self.azureservices = []

    def check_tenant(self, fail=True):
        url = f"https://login.microsoftonline.com/{self.domain}/.well-known/openid-configuration"
        response = requests.get(url, timeout=10)
        try:
            response.raise_for_status()
        except:
            if fail:
                print(f"No tenant associated with {self.domain}")
                sys.exit(0)
            else:
                return

        data = response.json()
        self.tenantregion = data.get('tenant_region_scope')
        self.tenantid = data.get('issuer')[24:-1]

        self.check_federated(self.domain, detail=True)

    def check_federated(self, domain, detail=False):
        url = f"https://login.microsoftonline.com/GetUserRealm.srf?login=aaaaa@{domain}"

        response = requests.get(url, timeout=10)
        data = response.json()
        sts = ""
        dtype = data.get('NameSpaceType')
        if dtype == "Federated":
            sts = data.get('AuthURL').split("/")[2]
        
        if detail:
            self.tenantbrand = data.get('FederationBrandName')
        
        return (dtype, sts)

    def get_tenant_domains_from_acs(self):
        # No working anymore, kept for posterity

        url = f"https://accounts.accesscontrol.windows.net/{self.domain}/metadata/json/1"

        response = requests.get(url, timeout=10)
        data = response.json()

        domains = set()
        domains.add(self.domain)
        audiences = data.get("allowedAudiences", [])

        for audience in audiences:
            match = re.search(r"@(.+)$", audience)
            if match:
                domain = match.group(1)

                # Filter out GUID-only entries (tenant IDs)
                if not re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    domain,
                    re.IGNORECASE,
                ):
                    domains.add(domain)

        self.domains = sorted(domains)

    def get_tenant_domains_from_api(self):
        # use api of https://micahvandeusen.com/tools/tenant-domains/
        api = f"https://tenant-api.micahvandeusen.com/search?tenant_id={self.tenantid}"
        response = requests.get(api, timeout=10)
        domains = response.json().get("domains", [])
        self.domains.append(self.domain)
        self.domains = sorted(set(self.domains) | set(domains))

    def check_destopsso_and_cloudsync(self):
        body = {
            "username": f"ADToAADSyncServiceAccount@{self.domain}",
            "isOtherIdpSupported": True,
            "checkPhones": True,
            "isRemoteNGCSupported": True,
            "isCookieBannerShown": False,
            "isFidoSupported": True,
            "originalRequest": "",
            "flowToken": "",
        }
        url = "https://login.microsoftonline.com/common/GetCredentialType"
        headers = {
            "User-Agent": "hello",
            "Content-Type": "application/json; charset=UTF-8",
        }
        response = requests.post(url, json=body, headers=headers)
        credentialType = response.json()
        
        self.desktopsso = credentialType["EstsProperties"].get("DesktopSsoEnabled", False)
        self.cloudsync = (credentialType.get("IfExistsResult") == 0)
    
    def check_mdi(self):
        if self.tenantname is None or self.tenantname == "Not Found":
            return "Unknown"
        tenant = self.tenantname.split(".", 1)[0]

        domains = [
            f"{tenant}.atp.azure.com",
            f"{tenant}-onmicrosoft-com.atp.azure.com",
        ]

        for domain in domains:
            try:
                socket.gethostbyname(domain)
                return domain
            except socket.gaierror:
                continue
        return "No"
    
    # https://www.netspi.com/blog/technical-blog/cloud-pentesting/enumerating-azure-services/
    def check_azureservices(self):
        if self.tenantname is None or self.tenantname == "Not Found":
            keywords = [self.domain.split(".", 1)[0]]
        else:
            keywords = [self.tenantname.split(".", 1)[0]]  # add keywork variations later

        for service in self.allazureservices:
            for keyword in keywords:
                try:
                    socket.gethostbyname(f"{keyword}.{service}")
                    self.azureservices.append((f"{keyword}.{service}",self.allazureservices[service]))
                except socket.gaierror:
                    continue

    def check_ghost_sender(self, endpoints):
        """Run a non-delivery SMTP probe and summarize its Ghost-Sender result."""
        try:
            mx_hosts = {
                answer.exchange.to_text().rstrip(".").lower()
                for answer in dns.resolver.resolve(self.domain, "MX")
            }
        except dns.exception.DNSException:
            mx_hosts = set()

        if any(host.endswith(".mail.protection.outlook.com") for host in mx_hosts):
            return "not vuln (MX points directly to Exchange Online)"
        if not endpoints:
            return "no exchange found"

        unknown = []
        for host in endpoints:
            smtp = smtplib.SMTP(timeout=5)
            try:
                smtp.connect(host, 25)
                code, message = smtp.ehlo("entrarecon.invalid")
                if code >= 400:
                    unknown.append(f"{host}: EHLO rejected ({code} {message!r})")
                    continue

                code, message = smtp.mail(f"ghost-sender-probe@{self.domain}")
                if code >= 400:
                    unknown.append(f"{host}: MAIL FROM rejected ({code} {message!r})")
                    continue

                code, message = smtp.rcpt(f"postmaster@{self.domain}")
                response = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else str(message)
                normalized = response.lower()
                if code in (250, 251) or "recipient address rejected: access denied" in normalized:
                    return "potentially vuln (recipient accepted / access denied)"
                if "tenantinboundattribution" in normalized or "direct send not allowed" in normalized or "5.7.51" in normalized:
                    return "not vuln (TenantInboundAttribution; Direct Send not allowed)"
                unknown.append(f"{host}: RCPT TO rejected ({code} {response})")
            except (OSError, smtplib.SMTPException, socket.timeout) as exc:
                unknown.append(f"{host}: SMTP probe failed ({exc})")
            finally:
                try:
                    smtp.close()
                except (OSError, smtplib.SMTPException):
                    pass

        if unknown:
            return f"unknown ({'; '.join(unknown)})"
        return "not vuln (Exchange inbound attribution enforced)"

    def check_autodiscover(self):
        host = f"autodiscover.{self.domain}"
        try:
            hostname, aliases, ips = socket.gethostbyname_ex(host)
            microsoft_suffixes = (
                ".outlook.com",
                ".office365.com",
                ".office.com",
                ".protection.outlook.com"
            )

            hosting = "self-hosted"
            for name in [hostname] + aliases:
                if name.endswith(microsoft_suffixes):
                    hosting = "hosted by microsoft"
                    break

            return f"autodiscover.{self.domain} ({hosting})"
        except socket.gaierror:
            return "Not found"
    
    def check_dkim(self,domain):
        dkim = f"selector1._domainkey.{domain}"
        tenantname = ""
        try:
            answers = dns.resolver.resolve(dkim, 'CNAME')
            for rdata in answers:
                cname = rdata.target.to_text()
                if cname.endswith(".onmicrosoft.com."):
                    tenantname = cname.split("_domainkey.",1)[-1][:-1]
                    return tenantname
            return tenantname
        except Exception as e:
                return tenantname

    def find_MOERA(self):
        self.tenantname = next((d for d in self.domains if d.endswith(".onmicrosoft.com") and not d.endswith(".mail.onmicrosoft.com")),"Not Found")
        if self.tenantname == "Not Found":
            moeraname = self.check_dkim(self.domain)
            #ensure domain found is in same tenant
            if moeraname != "":
                moera = EntraRecon(moeraname)
                moera.check_tenant()
                if moera.tenantid == self.tenantid:
                    self.tenantname = moeraname
                    self.domains.append(self.tenantname)
                    return
            for ext in ["", "group", "sa"]:
                moera1 = EntraRecon(f"{self.domain.split('.',1)[0]}{ext}.onmicrosoft.com")
                moera1.check_tenant(fail=False)
                if moera1.tenantid == self.tenantid:
                    self.tenantname = moera1.domain
                    self.domains.append(self.tenantname)
                    return



def main():
    parser = argparse.ArgumentParser(
        description="Entra ID external recon"
    )

    parser.add_argument("-d", "--domain", required=True, help="Domain to analyze")
    args = parser.parse_args()

    entrarecon = EntraRecon(args.domain)
    
    entrarecon.check_tenant()
    entrarecon.check_destopsso_and_cloudsync()
    entrarecon.get_tenant_domains_from_api()
    entrarecon.find_MOERA()

    max_len = max(len(d) for d in entrarecon.domains)

    info_domains = {}
    for domain in entrarecon.domains:
        (dtype, sts) = entrarecon.check_federated(domain)
        dkim = entrarecon.check_dkim(domain)
        info_domains[domain] = (dtype, sts, dkim)

    max_len1 = max(max(len(d[1]) for d in info_domains.values()), 3)

    print('')
    print(bold("General Information"))
    print(f"{bold('Tenant Brand:'):22} {entrarecon.tenantbrand}")
    print(f"{bold('Tenant Name:'):22} {entrarecon.tenantname}")
    print(f"{bold('Tenant ID:'):22} {entrarecon.tenantid}")
    print(f"{bold('Tenant Region:'):22} {entrarecon.tenantregion}")
    print('')
    print(bold("OnPrem Information"))
    print(f"{bold('DesktopSSO:'):22} {"Enabled" if entrarecon.desktopsso else "Disabled"}")
    print(f"{bold('Cloud Sync:'):22} {"Enabled" if entrarecon.cloudsync else "Disabled"}")
    print(f"{bold('MDI Instance:'):22} {entrarecon.check_mdi()}")
    print(f"{bold('Autodiscover:'):22} {entrarecon.check_autodiscover()}")
    print('')
    print("-" * (max_len+33+max_len1))
    print(f"{bold('Domain'):{max_len+8}} | {bold('Type'):17} | {bold('STS'):{max_len1+8}} | {bold('DKIM'):10}")
    print("-" * (max_len+33+max_len1))
    for domain in entrarecon.domains:
        (dtype, sts, dkim) = info_domains[domain]
        print(f"{domain:{max_len}} | {dtype:9} | {sts:{max_len1}} | {dkim}")
    print("-" * (max_len+33+max_len1))
    print('')

    entrarecon.check_azureservices()

    print(bold('Enumerating potential Azure services'))
    for service in entrarecon.azureservices:
        print(f"{bold(service[1])}: {service[0]}")

    email_services = [
        host for host, service in entrarecon.azureservices
        if service == "Email"
    ]
    print('')
    print(f"{bold('Ghost-Sender:')} {entrarecon.check_ghost_sender(email_services)}")


if __name__ == "__main__":
    main()
