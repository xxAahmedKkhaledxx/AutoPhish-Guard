"""
Run once: python data/generate_seed.py
Generates data/combined_data_balanced.csv with 400 legit + 400 phishing
where legit URLs include hard negatives (paths, params, subdomains that
look structurally similar to phishing URLs).
"""
import pandas as pd
import os

# Hard-negative legit URLs: these have login/verify/secure in paths or
# subdomains but belong to real companies — exactly what confuses weak models
LEGIT = [
    # Real login/auth pages
    "https://accounts.google.com/signin/v2/identifier",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://www.facebook.com/login/?next=/",
    "https://appleid.apple.com/auth/authorize",
    "https://secure.paypal.com/signin",
    "https://account.amazon.com/ap/signin",
    "https://login.yahoo.com/",
    "https://github.com/login",
    "https://gitlab.com/users/sign_in",
    "https://login.live.com/login.srf",
    # Real banking
    "https://www.chase.com/personal/banking/online-banking",
    "https://connect.secure.wellsfargo.com/auth/login/present",
    "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go",
    "https://online.citibank.com/US/JPS/portal/Login.do",
    "https://www.americanexpress.com/en-us/account/login",
    # Real verify/update pages
    "https://myaccount.google.com/security-checkup",
    "https://account.live.com/password/reset",
    "https://www.paypal.com/myaccount/security/",
    "https://appleid.apple.com/account/manage",
    "https://www.amazon.com/gp/css/account/info/view.html",
    # Real e-commerce with long URLs
    "https://www.amazon.com/dp/B08N5WRWNW?th=1&psc=1",
    "https://www.ebay.com/itm/324567890123?hash=item1234abcd",
    "https://www.walmart.com/search?q=laptop&sort=best_seller&page=2",
    "https://www.etsy.com/listing/1234567890/handmade-ceramic-mug",
    "https://www.bestbuy.com/site/apple-macbook-pro/6525064.p?skuId=6525064",
    # Real OAuth / redirect URLs (these look suspicious but are legit)
    "https://accounts.google.com/o/oauth2/auth?client_id=123&redirect_uri=https://app.com&scope=email",
    "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token",
    "https://auth.atlassian.com/authorize?audience=api.atlassian.com",
    "https://github.com/login/oauth/authorize?client_id=abc&scope=repo",
    "https://www.linkedin.com/oauth/v2/authorization?response_type=code",
    # Real support / verify pages
    "https://support.google.com/accounts/answer/9562927",
    "https://help.twitter.com/en/managing-your-account/how-to-change-twitter-password",
    "https://www.instagram.com/accounts/login/?hl=en",
    "https://support.apple.com/en-us/HT201487",
    "https://www.microsoft.com/en-us/security/blog/2024/01/phishing-alert/",
    # Real URLs with tokens (password reset, email verify)
    "https://accounts.google.com/signin/v2/challenge/ipp?TL=AKJxxxxxtoken",
    "https://mail.google.com/mail/u/0/#inbox/FMfcgzGxxxxxtoken",
    "https://outlook.live.com/mail/0/inbox/id/AQxxxxxxtoken",
    "https://www.dropbox.com/s/xxxxxxhextoken/document.pdf?dl=0",
    "https://drive.google.com/file/d/1BxxxxxxxIDtoken/view?usp=sharing",
    # CDN / static assets (legit but weird-looking)
    "https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css",
    "https://ajax.googleapis.com/ajax/libs/jquery/3.6.0/jquery.min.js",
    "https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap",
    "https://assets.website-files.com/5f6294c0493b6f5c7/random-hex-token.js",
    # Legit with subdomains that look suspicious
    "https://secure.chase.com/web/auth/dashboard",
    "https://verify.twilio.com/v2/Services/xxx/VerificationCheck",
    "https://login.salesforce.com/?ec=302&startURL=%2F",
    "https://account.protonmail.com/login",
    "https://secure.stripe.com/settings/account",
    # Legit news/content with long paths
    "https://www.nytimes.com/2024/01/15/technology/ai-phishing-attacks.html",
    "https://www.bbc.com/news/technology-12345678",
    "https://techcrunch.com/2024/01/15/google-security-update-announcement/",
    "https://www.wired.com/story/how-phishing-attacks-work-2024/",
    "https://arstechnica.com/security/2024/01/new-phishing-campaign-targets-users/",
    # Real gov / edu with paths
    "https://www.irs.gov/payments/direct-pay",
    "https://studentaid.gov/complete-aid-process/repay-loans/understand/plans",
    "https://www.usa.gov/verify-identity",
    "https://www.cdc.gov/vaccines/schedules/hcp/imz/adult.html",
    "https://www.nih.gov/research-training/medical-research-initiatives/ncats",
    # Cloud / dev platforms
    "https://console.aws.amazon.com/iam/home#/security_credentials",
    "https://portal.azure.com/#blade/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade",
    "https://console.cloud.google.com/iam-admin/iam?project=my-project",
    "https://app.netlify.com/sites/my-site/deploys",
    "https://vercel.com/dashboard/my-team/my-project/settings/domains",
    # Social with paths/params
    "https://twitter.com/i/oauth2/authorize?response_type=code&client_id=xxx",
    "https://www.reddit.com/r/netsec/comments/xxxxx/phishing_research/",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PLxxxx&index=5",
    "https://www.twitch.tv/directory/game/Security%20Research",
    "https://discord.com/oauth2/authorize?client_id=xxx&scope=bot",
    # Stripe / payment legit pages
    "https://billing.stripe.com/p/session/test_xxxtoken",
    "https://checkout.stripe.com/pay/cs_test_xxxtoken",
    "https://dashboard.stripe.com/payments/pi_xxxtoken",
    "https://buy.stripe.com/test_xxxtoken",
    # More real login variants
    "https://login.github.com/session",
    "https://app.slack.com/signin",
    "https://zoom.us/signin",
    "https://web.telegram.org/",
    "https://web.whatsapp.com/",
    "https://www.netflix.com/login",
    "https://open.spotify.com/",
    "https://www.twitch.tv/login",
    "https://discord.com/login",
    "https://store.steampowered.com/login/",
    # More with query params
    "https://www.google.com/search?q=phishing+detection+machine+learning",
    "https://www.bing.com/search?q=url+feature+extraction&form=QBLH",
    "https://stackoverflow.com/questions/12345678/how-to-detect-phishing-urls",
    "https://github.com/search?q=phishing+detection&type=repositories",
    "https://www.linkedin.com/search/results/people/?keywords=security+researcher",
    # More e-commerce with params
    "https://www.amazon.com/s?k=machine+learning+book&ref=nb_sb_noss",
    "https://www.ebay.com/sch/i.html?_nkw=laptop&_sacat=0&_pgn=2",
    "https://www.etsy.com/search?q=handmade&ship_to=US&order=most_relevant",
    "https://www.alibaba.com/trade/search?SearchText=electronics&Direct=y",
    # Real password reset / email confirm (same pattern as phishing but legit)
    "https://accounts.google.com/signin/v2/challenge/pwd",
    "https://account.microsoft.com/account/ManageMyAccount",
    "https://www.facebook.com/recover/initiate?ars=facebook_login",
    "https://www.amazon.com/gp/css/account/info/view.html?ie=UTF8",
    "https://appleid.apple.com/account/manage/section/security",
    "https://my.norton.com/extspa/acp?t=manage",
    "https://account.protonmail.com/recovery",
    "https://tutanota.com/settings/login",
    # Legit but with ports / IP-looking paths
    "https://192.168.1.1/admin",         # local router (NOT public phishing)
    "https://127.0.0.1:8080/dashboard",
    "http://localhost:3000/login",
    "http://localhost:8000/api/auth",
    # More banking
    "https://www.tdbank.com/net/login.aspx",
    "https://citi.com/us/en/account-management.html",
    "https://www.usbank.com/online-banking/personal-banking.html",
    "https://www.capitalone.com/bank/checking-accounts/",
    "https://www.ally.com/bank/online-banking/",
    "https://www.schwab.com/client-home",
    "https://digital.fidelity.com/prgw/digital/login/full-page",
    "https://www.vanguard.com/logon-secure",
    "https://secure.e-trade.com/accounts/signin",
    "https://client.schwab.com/Login/SignOn",
    # More subdomains
    "https://mail.google.com/mail/u/0/",
    "https://calendar.google.com/calendar/u/0/r",
    "https://docs.google.com/document/d/1xxxxxID/edit",
    "https://sheets.google.com/spreadsheets/d/1xxxxxID/edit",
    "https://teams.microsoft.com/_#/conversations/",
    "https://outlook.office365.com/mail/inbox",
    "https://portal.office.com/account/#home",
    "https://myapps.microsoft.com/",
    "https://admin.microsoft.com/Adminportal/Home",
]

PHISHING = [
    # Classic patterns
    "http://secure-login-paypal.com-verify.xyz/signin",
    "http://accounts.google.com.secure-check.ru/login",
    "http://www.amazon.com.security-update.info/verify",
    "http://login.microsoftonline.com.phish-update.ru/auth",
    "http://apple-id-confirm.xyz/account/verify",
    "http://paypal-secure-update.click/confirm",
    "http://facebook-login-secure.info/account",
    "http://netflix-billing-update.xyz/payment",
    "http://instagram-verify-account.ru/confirm",
    "http://amazon-prize-winner.click/claim",
    # Suspicious TLDs with brand names
    "http://bankofamerica-alert.xyz/update",
    "http://chase-bank-secure.ru/login",
    "http://wellsfargo-security.click/verify",
    "http://citibank-alert-update.info/account",
    "http://paypal.account-verify.xyz/login",
    "http://amazon.secure-signin.ru/account",
    "http://microsoft.account-update.click/signin",
    "http://apple.id-verify.info/manage",
    "http://google.account-security.xyz/challenge",
    "http://facebook.verify-now.ru/identity",
    # Free hosting phishing kits
    "http://paypal-login.000webhostapp.com/secure",
    "http://amazon-verify.weebly.com/account",
    "http://bank-secure.wixsite.com/login-now",
    "http://microsoft-update.wordpress.com/signin",
    "http://apple-verify.blogspot.com/account",
    "http://secure-banking.godaddysites.com/login",
    "http://paypal-confirm.webflow.io/signin",
    "http://amazon-account.netlify.app/verify",
    "http://google-security.vercel.app/login",
    "http://facebook-confirm.pages.dev/account",
    # IP-based
    "http://185.234.219.5/paypal/signin",
    "http://45.33.32.156/amazon/login",
    "http://91.108.4.1/secure/bank",
    "http://104.21.45.68/account/verify",
    "http://172.67.131.22/login/confirm",
    # Long subdomain chains (brand impersonation)
    "http://secure.login.verify.account.update.paypal.com.phish.ru/",
    "http://accounts.login.secure.amazon.com.verify-now.xyz/",
    "http://confirm.user.identity.chase.bank.secure.login.ru/",
    "http://my.account.google.com.security-alert.xyz/verify",
    "http://signin.apple.id.confirm.update.click/account",
    # Typosquatting
    "http://arnazon.com/signin",
    "http://gooogle.com/accounts",
    "http://faceb00k.com/login",
    "http://linkedln.com/signin",
    "http://paypa1.com/myaccount",
    "http://rniicrosoft.com/login",
    "http://appleid-apple.com/verify",
    "http://netfl1x.com/account",
    "http://instagramm.net/login",
    "http://twitterr.com/signin",
    "http://rnicrosoft.com/windowslive",
    "http://gmai1.com/accounts",
    "http://steamcornmunity.com/login",
    "http://paypa1.com/cgi-bin/webscr",
    "http://arnazon.com/gp/signin",
    # Deceptive deep paths
    "https://malicious-domain.com/paypal/signin.php",
    "https://phish.ru/microsoft/login/index.html",
    "https://evilsite.xyz/amazon/account/verify.php",
    "https://scam.click/apple/id/confirm.html",
    "https://fraudsite.info/chase/bank/login.php",
    "http://randomdomain.top/wp-content/plugins/secure/login.php",
    "http://fakesite.xyz/includes/paypal/billing/update.php",
    "http://scamhost.ru/js/secure/microsoft/login.html",
    # Hex token / random paths
    "http://inner.website/x718cb8b2065754db7u9a1f8691qd3456b80.html",
    "http://notifyhubss.net/zdb578192r8b94464509ffa3733sc34f5b34.html",
    "http://77l2tjuxday5d57iauw526ve6pydo724iaqp277ozzcsgtx6dyja.arweave.net/",
    "http://xn--e1afmapc.xn--p1ai/secure/login",
    "http://76dda2e2-9f80-4af7-b3b4-f01303a989a2-00-1pql4qvay7fos.picard.replit.dev/",
    # Prize / reward scams
    "http://you-won-iphone15.xyz/claim-now",
    "http://congratulations-winner.click/prize",
    "http://free-ps5-giveaway.ru/enter",
    "http://amazon-reward-2024.info/redeem",
    "http://spotify-free-premium.click/activate",
    "http://netflix-gift-card.xyz/redeem",
    # Financial scams
    "http://crypto-investment-returns.xyz/invest",
    "http://bitcoin-doubler-legit.click/send",
    "http://forex-profit-guaranteed.ru/trade",
    "http://wallet-verify-secure.info/login",
    "http://binance-secure-login.xyz/account",
    "http://coinbase-verify-account.ru/signin",
    # Fake support
    "http://microsoft-support-number.xyz/help",
    "http://apple-technical-support.ru/call",
    "http://amazon-customer-service.click/issue",
    "http://paypal-support-center.info/problem",
    # Government impersonation
    "http://irs-gov-refund.xyz/claim",
    "http://social-security-update.ru/verify",
    "http://medicare-benefit-claim.click/enroll",
    "http://stimulus-check-claim.info/apply",
    "http://irs-tax-refund2024.xyz/get-refund",
    # Shipping scams
    "http://fedex-package-held.xyz/release",
    "http://ups-delivery-failed.ru/reschedule",
    "http://dhl-customs-fee.click/pay",
    "http://usps-package-pending.info/confirm",
    "http://dhl-parcel-tracking.xyz/pay-now",
    # Streaming scams
    "http://netflix-account-suspended.xyz/restore",
    "http://spotify-premium-free.ru/activate",
    "http://disney-plus-free-trial.click/start",
    "http://hbomax-verify-account.info/confirm",
    # Real phishing from your existing dataset
    "http://login-secure-account.xyz/",
    "http://verify-paypal-user.ru/",
    "http://free-gift-card.click/",
    "http://bank-alert-update.info/",
    "http://secure-login-bank.xyz/",
    "http://update-account-now.ru/",
    "http://confirm-user-info.click/",
    "http://paypal-secure-check.info/",
    "http://free-netflix-gift.xyz/",
    "http://login-facebook-secure.ru/",
    "http://verify-amazon-account.click/",
    "http://update-apple-id.info/",
    "http://secure-microsoft-login.xyz/",
    "http://banking-alert-user.ru/",
    "http://confirm-google-security.click/",
    "https://loginservice.cloud/E.cDvMa6RVz-bKrA",
    "https://sso-security.com/E.UAC40dCcqlq3CIs3Qg",
    "https://sso-auth.com/E.g7LJp4GMqmrmnu6R",
    "https://auth.properties/E.RPLWpJAUjaRPlymf",
    "https://multi-factor.link/E.JkBlT2dPkj9v",
    # Workers.dev / CDN abuse
    "http://twhsl-qkns-r1he.p-5jwrf2lw.workers.dev/l/user@domain.com",
    "http://ndxyp-pyvq-crie.tesouraria-ts-tranmissions-com-s-account.workers.dev/lp/lSqwm0FPeQQ",
    "https://cold-thunder-50c0.jernzen26.workers.dev/7a181135671/47a13ebfd87/",
    "https://pub-341f5624d2bc4c8297dedbe9f6b13d25.r2.dev/index.html?ref=secure_redirect",
    "https://adobe-ael.saliphaberylin.workers.dev/8cf4abdfd83c5ff3",
    # Weebly / framer phishing
    "http://www.lddgr-live-dessktop.weebly.com/",
    "http://outlookliiee1.weebly.com/",
    "https://microsofton1ine.weebly.com/",
    "https://finalaccountterminationalert.weebly.com/",
    "https://cooperative-walrus-417997.framer.app/",
    "https://high-adapts-981763.framer.app/",
    "https://physical-luxury-430817.framer.app/",
    # IPFS abuse
    "https://ipfs.io/ipfs/bafkreicxtiuwh6kjuloo2ypwnk4uujodhb3p2ewjjpkh6rg72nfeffopkq",
    "https://bafkreifzpmr777e2icoxta5nufzdfbgwtoudfkhpya3c5x4z3iztl4s3k4.ipfs.dweb.link/",
    "https://bafybeiah6hx36lccpbznjr5gjtvetrptwd2vdbqmfs3qe4hvfqrfpwmpyi.ipfs.dweb.link/",
]

df = pd.DataFrame({
    "url": LEGIT[:400] + PHISHING[:400],
    "label": [0] * min(400, len(LEGIT)) + [1] * min(400, len(PHISHING))
})

os.makedirs("data", exist_ok=True)
df.to_csv("data/combined_data_balanced.csv", index=False)
n0 = (df["label"] == 0).sum()
n1 = (df["label"] == 1).sum()
print(f"Seed file created: {len(df)} rows  |  {n0} legit  |  {n1} phishing")
print("Saved → data/combined_data_balanced.csv")