const initial=[
["AUP","Acceptable Use Policy","Explains how users can work with or use organizational tools."],
["Bash","Bourne-again shell","A command-line shell used to execute commands and automate tasks."],
["AES","Advanced Encryption Standard","An encryption standard used by the government."],
["AH","Authentication Header","An IPsec protocol that provides authentication and integrity protection."],
["AIS","Automated Indicator Sharing","A system to share information about cyber threats between organizations."],
["API","Application Programming Interface","An interface that allows data to be exchanged between applications."],
["BIA","Business Impact Analysis","Analyzes threats and how they could affect a company."],
["BGP","Border Gateway Protocol","Routes data between different networks across the internet."],
["ATT/CK","Adversarial Tactics, Techniques, and Common Knowledge","A framework for describing common adversary tactics and techniques."],
["ASLR","Address Space Layout Randomization","Randomizes memory addresses to make exploitation harder."],
["BPA","Business Partners Agreement","Defines responsibilities between business partners."],
["BPDU","Bridge Protocol Data Unit","Exchanges information between network switches."],
["CAR","Corrective Action Recovery","Documents problems and how to fix them (wording transcribed from the notes)."],
["CASB","Cloud Access Security Broker","Monitors and enforces policies when users access cloud systems."],
["CBC","Cipher Block Chaining","An encryption mode where each plaintext block is combined with the previous ciphertext block."],
["CCMP","Counter Mode CBC-MAC Protocol","Provides encryption and integrity protection for wireless communications."],
["CCTV","Closed-Circuit Television","Security camera surveillance system."],
["CERT","Computer Emergency Response Team","A team that responds to computer security incidents."],
["CFB","Cipher Feedback","An encryption mode that uses previous ciphertext as feedback."],
["APT","Advanced Persistent Threat","A prolonged, targeted cyber threat."],
["CHAP","Challenge Handshake Authentication Protocol","An authentication protocol used to verify a user."],
["CIO","Chief Information Officer","An executive responsible for an organization's information technology."],
["CIRT","Computer Incident Response Team","A team that responds to cybersecurity incidents."],
["CMS","Content Management System","Helps create and manage content without writing all the code."],
["COBO","Corporate Owned Business Only","Devices owned by a company and used only for work."],
["COPE","Corporate Owned Personally Enabled","Company-owned devices that employees can also use personally."],
["CP","Contingency Plan","A plan for responding to unexpected disruptions."],
["CRC","Cyclic Redundancy Check","Detects errors in transmitted or stored data."],
["CSO","Chief Security Officer","An executive responsible for an organization's security."],
["STP","Spanning Tree Protocol","Prevents switching loops in Ethernet networks."],
["DHCP","Dynamic Host Configuration Protocol","Automatically assigns IP configuration to devices."],
["TFTP","Trivial File Transfer Protocol","A simple protocol for transferring files."],
["CSP","Cloud Service Provider","A company that provides cloud services."],
["CSR","Certificate Signing Request","A request submitted to a certificate authority for a digital certificate."],
["CSRF","Cross-Site Request Forgery","A web attack that tricks an authenticated user into making an unwanted request."],
["CSU","Channel Service Unit","A device that connects a digital communications line to network equipment."],
["CTR","Counter Mode","An encryption mode that uses a counter to generate a sequence of encrypted blocks."],
["CTO","Chief Technology Officer","An executive responsible for an organization's technology strategy."]
];
const $=id=>document.getElementById(id);
let custom=read("ct-custom",[]), known=new Set(read("ct-known",[])), deck=[...initial,...custom], order=[],pos=0,revealed=false,mode="all";
function read(k,f){try{return JSON.parse(localStorage.getItem(k))??f}catch{return f}}
function persist(){localStorage.setItem("ct-custom",JSON.stringify(custom));localStorage.setItem("ct-known",JSON.stringify([...known]))}
function esc(s){return String(s).replace(/[&<>"']/g,x=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[x]))}

/* Module mapping follows the user's supplied Security+ topic lists.
   Acronyms not present in a module list remain available in All acronyms. */
const moduleTerms={
"1":`AAA 3DES AES AES-256 CA CBC CFB CRC CRL CSR CTM DES DHE DSA ECB ECC ECDHE ECDSA FDE EFS GCM GPG HMAC HSM IDEA IV KEK MAC MD5 OCSP OID P12 PBKDF2 PEM PFS PGP PKCS PKI PSK RA RC4 RIPEMD RSA S/MIME SAN SCEP SED SHA TPM XOR`,
"2":`APT ARP ASLR DEP CSRF XSRF XSS SQLi DLL SEH DoS DDoS RTBH RAT PUP SPIM VBA MBR IoC TTP ATT&CK TOC TOU`,
"3":`CASB CSP IaaS PaaS SaaS MaaS IaC SDN SD-WAN SASE VPC VM VDI VDE SoC FPGA RTOS ICS SCADA OT IoT HVAC MFD MFP AP WAP WAF NGFW UTM SWG NAC VPN VLAN VLSM GRE LAN MAN MPLS MTU BGP BPDU OSPF NAT DNAT PAT DHCP DNS DNSSEC TSIG DSL CSU ICMP IP TCP/IP UDP NTP PBX POTS VoIP VTC RTP SRTP MDF IDF UTP PAC HIDS HIPS IDS IPS NIDS NIPS WIDS WIPS AH ESP IKE IPSec L2TP PPP PPTP RAS RDP SSH SSL TLS WTLS HTTP HTTPS SHTTP FTP FTPS SFTP SMB DLP PII PHI HA RAID UPS PDU CCTV PTZ UAV RFID NFC BIOS UEFI`,
"4":`BYOD COPE CYOD COBO MDM UEM EDR XDR AV GPO SE Linux FIM FACL NTFS IAM SSO IdP SAML OAUTH LDAP KDC TGT RADIUS TACACS+ EAP PEAP CHAP MSCHAP PAP NTLM LEAP MFA 2FA HOTP TOTP PIV PAM ACL DAC MAC RBAC WEP WPA WPS TKIP CCMP SAE DKIM DMARC SPF MX SMTP SMTPS IMAP POP SIEM SOAR SOC SNMP PCAP UBA CVE CVSS OVAL SCAP OWASP OSINT STIX TAXII AIS IR IRP CIRT CERT CAPTCHA RAD SDLC SDLM UAT`,
"5":`ALE ARO SLE BIA BCP COOP CP DRP RTO RPO MTBF MTTF MTTR ROI CAR BPA MOA MOU MSA NDA SLA SOW MSP MSSP WO AUP EULA GDPR PCI DSS ISO NIST IEEE DPO CIO CSO CTO DBA ISSO`
};
const moduleNames={"1":"Module 1 · General Security Concepts","2":"Module 2 · Threats, Vulnerabilities & Mitigations","3":"Module 3 · Security Architecture","4":"Module 4 · Security Operations","5":"Module 5 · Security Program Management"};
const normalize=s=>String(s).toUpperCase().replace(/[^A-Z0-9]/g,"");
const moduleSets={};
for(const [m,list] of Object.entries(moduleTerms)) moduleSets[m]=new Set(list.split(/\s+/).map(normalize));
function belongs(c,m){return moduleSets[m]?.has(normalize(c[0]))||false}
function activeDeck(){return mode==="all"?deck:deck.filter(c=>deck.indexOf(c)<initial.length&&belongs(c,mode))}
function rebuild(reset=true){const cards=activeDeck();order=cards.map(c=>deck.indexOf(c));if(reset)pos=0;pos=Math.min(pos,Math.max(0,order.length-1));revealed=false;render()}
function current(){return deck[order[pos]]}
function stats(){const cards=activeDeck(),knownCount=cards.filter(c=>known.has(c[0])).length;$("total").textContent=cards.length;$("known").textContent=knownCount;$("remaining").textContent=cards.length-knownCount;$("progress").style.width=(cards.length?knownCount/cards.length*100:0)+"%"}
function render(){let c=current(),cards=activeDeck();$("modeInfo").textContent=mode==="all"?"Review every acronym in your trainer, including custom terms.":`${moduleNames[mode]} · ${cards.length} matching cards currently in your trainer.`;
if(!c){$("front").textContent="No cards yet";$("back").textContent="";$("definition").textContent="The supplied module list contains more acronyms than are currently in your trainer. Add their meanings as cards to study them here.";$("category").textContent=mode==="all"?"ALL":`MODULE ${mode}`;$("counter").textContent="0 cards in this mode";$("answer").classList.add("hidden");$("reveal").classList.remove("hidden");$("prev").disabled=true;$("next").disabled=true;$("mastered").disabled=true;$("missed").disabled=true;stats();return}
$("front").textContent=c[0];$("back").textContent=c[1];$("definition").textContent=c[2];$("category").textContent=deck.indexOf(c)>=initial.length?"CUSTOM":(mode==="all"?"COMPTIA":`MODULE ${mode}`);$("counter").textContent=`Card ${pos+1} of ${order.length}`;$("answer").classList.toggle("hidden",!revealed);$("reveal").classList.toggle("hidden",revealed);$("prev").disabled=pos===0;$("next").disabled=pos===order.length-1;$("mastered").disabled=!revealed;$("missed").disabled=!revealed;stats()}
$("mode").value=mode;
$("mode").onchange=()=>{mode=$("mode").value;rebuild(true)};
function move(n){pos=Math.max(0,Math.min(order.length-1,pos+n));revealed=false;render()}
$("reveal").onclick=()=>{revealed=true;render()};$("prev").onclick=()=>move(-1);$("next").onclick=()=>move(1);
$("mastered").onclick=()=>{known.add(current()[0]);persist();if(pos<order.length-1)move(1);else render()};
$("missed").onclick=()=>{known.delete(current()[0]);persist();move(1)};
$("shuffle").onclick=()=>{for(let i=order.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[order[i],order[j]]=[order[j],order[i]]}pos=0;revealed=false;render()};
function tab(name){document.querySelectorAll("nav button").forEach(b=>b.classList.toggle("active",b.dataset.tab===name));document.querySelectorAll(".section").forEach(s=>s.classList.toggle("active",s.id===name));if(name==="library")renderList()}
document.querySelectorAll("nav button").forEach(b=>b.onclick=()=>tab(b.dataset.tab));
function renderList(){let q=$("search").value.toLowerCase(),found=activeDeck().filter(c=>c.join(" ").toLowerCase().includes(q));$("list").innerHTML=found.map(c=>`<div class="list-item"><div class="row"><strong>${esc(c[0])}</strong><span class="pill">${known.has(c[0])?"✓ Known":"To review"}</span></div><div style="margin-top:5px">${esc(c[1])}</div><div class="muted small" style="margin-top:4px">${esc(c[2])}</div></div>`).join("")||'<div class="empty">No matching terms.</div>'}
$("search").oninput=renderList;
$("save").onclick=()=>{let f=$("newFront").value.trim().toUpperCase(),b=$("newBack").value.trim(),d=$("newDef").value.trim();if(!f||!b){$("message").textContent="Enter an acronym and its full meaning.";return}if(deck.some(c=>c[0].toUpperCase()===f)){$("message").textContent="That acronym already exists.";return}let c=[f,b,d||"Custom term added to your vocabulary."];custom.push(c);deck.push(c);if(mode!=="all"){mode="all";$("mode").value="all"}rebuild(false);persist();$("newFront").value="";$("newBack").value="";$("newDef").value="";$("message").textContent="✓ Term saved on this device.";stats()};
rebuild(true);
