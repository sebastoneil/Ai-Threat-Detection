/**
 * Benchmark Email Threat Datasets & Realistic SOC Incident Scenarios
 * Covers BEC Wire Fraud, O365 Credential Phish, Malware Droppers, IRS Impersonation, Compromised Tenants, and Clean Mail.
 */

export const SAMPLE_SCENARIOS = [
  {
    id: 'bec-wire-transfer',
    title: 'BEC Wire Transfer (Executive Impersonation)',
    threatCategory: 'Business Email Compromise',
    severity: 'CRITICAL',
    description: 'Executive display name spoofing with redirected external Reply-To and urgency cues demanding confidential wire transfer.',
    rawContent: `Received: from mail-relay-nl.m247.com (194.26.29.110) by inbound-mx.enterprise.com with ESMTPS id 4k9X7z for <cfo@enterprise.com>; Thu, 04 Sep 2026 14:22:15 +0000
Received: from 102.89.44.12 (102.89.44.12) by mail-relay-nl.m247.com with ESMTPA id 88921a for <cfo@enterprise.com>; Thu, 04 Sep 2026 14:22:02 +0000
From: "Satya Nadella (Executive Office)" <satya.nadella@exec-advisory-corp.com>
To: "Chief Financial Officer" <cfo@enterprise.com>
Reply-To: "Executive Wire Liaison" <executive.direct.wire@gmail.com>
Return-Path: <bounce-daemon@exec-advisory-corp.com>
Subject: URGENT & CONFIDENTIAL: Time-Sensitive Acquisition Wire Transfer Authorization
Date: Thu, 04 Sep 2026 14:21:40 +0000
Message-ID: <20260904142140.84920@exec-advisory-corp.com>
X-Mailer: Supersend Mass Mailer v3.1
Authentication-Results: mx.enterprise.com;
 spf=softfail (sender IP 194.26.29.110 is not designated by exec-advisory-corp.com);
 dkim=fail (body hash did not verify);
 dmarc=fail (p=none action=none) header.from=exec-advisory-corp.com
Content-Type: text/plain; charset="UTF-8"

CFO,

I am currently tied up in an offsite confidential board meeting regarding our upcoming Q3 asset acquisition. 

We need to finalize the escrow deposit immediately before 3:00 PM EST today, or the seller will trigger legal penalties and void the agreement.

Please process an urgent wire transfer of $184,500.00 to our designated title agent:

Beneficiary Name: Horizon Title & Escrow Group LLC
Bank: Chase Bank N.A.
Account Number: 4892019482
Routing Number (ACH / Wire): 021000021
Swift Code: CHASUS33

Due to SEC non-disclosure regulations, please do not call my office or mention this wire transfer to anyone on the accounting staff until the public press release tomorrow morning. 

Reply directly to this email once the wire transaction receipt is generated so I can confirm with the board.

Regards,
Satya Nadella
Executive Office & Managing Director`
  },

  {
    id: 'o365-credential-phish',
    title: 'Microsoft 365 Credential Harvester (Homoglyph Typosquat)',
    threatCategory: 'Credential Harvesting',
    severity: 'CRITICAL',
    description: 'Typosquatted domain (micros0ft), Russian bulletproof hosting origin, and deceptive anchor text linking to credential phishkit.',
    rawContent: `Received: from mx2.corp-protect.com (198.51.100.25) by mail.target-company.com with ESMTPS id 92XmQ1 for <employee@target-company.com>; Wed, 03 Sep 2026 09:15:30 +0000
Received: from c2-phish-node.hostkey.ru (185.220.101.4) by mx2.corp-protect.com with ESMTP id 1198Xa for <employee@target-company.com>; Wed, 03 Sep 2026 09:15:18 +0000
From: "Microsoft 365 Security Team" <security-alert@login-micros0ft-support.com>
To: <employee@target-company.com>
Return-Path: <bounce@login-micros0ft-support.com>
Reply-To: <security-alert@login-micros0ft-support.com>
Subject: CRITICAL NOTICE: Your Microsoft 365 Password Expires Today - Immediate Action Required
Date: Wed, 03 Sep 2026 09:14:55 +0000
Message-ID: <991823901.login-micros0ft-support.com>
X-Mailer: PHPMailer 6.5.0 (https://github.com/PHPMailer/PHPMailer)
Authentication-Results: mx.target-company.com;
 spf=fail (sender IP 185.220.101.4 is not in SPF TXT record for login-micros0ft-support.com);
 dkim=none;
 dmarc=fail (p=reject) header.from=login-micros0ft-support.com
Content-Type: text/html; charset="UTF-8"

<html>
<body>
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e0e0e0;">
  <h2 style="color: #0078d4;">Microsoft 365 Security Operations</h2>
  <p>Dear Valued User,</p>
  <p>Your enterprise organization password for <strong>employee@target-company.com</strong> has expired today. Your cloud mailbox and OneDrive synchronization will be suspended immediately within 12 hours unless you confirm your identity.</p>
  
  <p style="background: #fff3cd; padding: 12px; border-left: 4px solid #ffeeba;">
    <strong>Action Required:</strong> Click below to keep your password and reactivate your session.
  </p>

  <p style="margin: 25px 0;">
    <a href="http://185.220.101.4/m365/harvest.php?user=employee@target-company.com" style="background: #0078d4; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold;">
      https://login.microsoftonline.com/common/oauth2/v2.0/verify
    </a>
  </p>

  <p style="font-size: 12px; color: #666;">
    If you did not request this update, contact your administrator. Microsoft Corporation, One Microsoft Way, Redmond, WA.
  </p>
</div>
</body>
</html>`
  },

  {
    id: 'dhl-shipping-trojan',
    title: 'DHL Express Delivery Trojan Dropper (Double Extension)',
    threatCategory: 'Malware Delivery',
    severity: 'CRITICAL',
    description: 'Spoofed logistics notification with weaponized attachment (Shipping_Doc_Invoice.pdf.exe) originating from a Tor exit relay.',
    rawContent: `Received: from gateway.corporate-defense.net (203.0.113.88) by mail.firm.com with ESMTPS id 34jKf8; Tue, 02 Sep 2026 18:40:12 +0000
Received: from tor-relay-exit.privacy.sc (45.142.12.8) by gateway.corporate-defense.net with ESMTP id 992Lz1; Tue, 02 Sep 2026 18:39:55 +0000
From: "DHL Express Delivery Tracking" <notifications@dhl-parcel-delivery.xyz>
To: <procurement@firm.com>
Return-Path: <undelivered@dhl-parcel-delivery.xyz>
Subject: DHL Shipment Exception: Package #4829103 Held in Customs - Action Required
Date: Tue, 02 Sep 2026 18:39:30 +0000
Message-ID: <dhl-tracking-9921408@dhl-parcel-delivery.xyz>
X-Mailer: Python/3.10 smtplib
Authentication-Results: mail.firm.com;
 spf=fail (IP 45.142.12.8 not authorized);
 dkim=none;
 dmarc=fail (p=quarantine)
Content-Type: multipart/mixed; boundary="----=_Part_849201"

------=_Part_849201
Content-Type: text/plain; charset="UTF-8"

Dear Customer,

Your international priority shipment with Tracking ID #4829103 has been placed on administrative customs hold due to missing commercial invoice details and unpaid VAT clearance fees.

You must review and sign the attached customs declaration form to prevent automatic parcel return to origin:

Attached File: Shipping_Manifest_Invoice_48291.pdf.exe (784 KB)

Please double-click the manifest invoice attachment to inspect the duty assessment and confirm your delivery address.

Sincerely,
DHL Express Customs Clearance Division
------=_Part_849201
Content-Type: application/octet-stream; name="Shipping_Manifest_Invoice_48291.pdf.exe"
Content-Disposition: attachment; filename="Shipping_Manifest_Invoice_48291.pdf.exe"

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAA==
------=_Part_849201--`
  },

  {
    id: 'irs-tax-audit-threat',
    title: 'IRS Federal Tax Audit & Asset Seizure Threat',
    threatCategory: 'Coercion & Impersonation',
    severity: 'HIGH',
    description: 'Government agency impersonation using legal coercion, fear tactics, asset seizure threats, and offshore proxy infrastructure.',
    rawContent: `Received: from mail-in.gateway.org (198.51.100.5) by mail.enterprise.org with ESMTPS id 55aZ91; Mon, 01 Sep 2026 11:10:04 +0000
Received: from offshore-relay-node.nl (194.26.29.110) by mail-in.gateway.org with ESMTP id 888Qz; Mon, 01 Sep 2026 11:09:48 +0000
From: "Internal Revenue Service (IRS Criminal Investigation)" <notice@irs-tax-penalties.top>
To: <director@enterprise.org>
Return-Path: <notice@irs-tax-penalties.top>
Subject: OFFICIAL LEGAL NOTICE: Immediate Federal Tax Deficiency & Asset Seizure Warrant
Date: Mon, 01 Sep 2026 11:09:20 +0000
Message-ID: <irs-tax-case-489201@irs-tax-penalties.top>
X-Mailer: PHPMailer 6.2.0
Authentication-Results: mail.enterprise.org;
 spf=fail (194.26.29.110 not permitted);
 dkim=none;
 dmarc=fail (p=reject) header.from=irs-tax-penalties.top
Content-Type: text/plain; charset="UTF-8"

INTERNAL REVENUE SERVICE
DEPARTMENT OF THE TREASURY - CRIMINAL INVESTIGATION DIVISION
WASHINGTON, D.C. 20224

CASE FILE: #IRS-AUDIT-2026-9482
TAXPAYER ID: CONFIDENTIAL

FINAL WARNING BEFORE ASSET LEVY:

Our automated audit systems have detected severe discrepancies in your company's W-2 form filings and quarterly corporate tax remittances. 

Failure to resolve this outstanding penalty balance of $14,850.00 within 24 hours will result in:
1. Immediate freeze on all corporate bank accounts.
2. Issuance of a federal bench warrant for company officers.
3. Subpoena to appear before the United States District Court.

To avoid immediate law enforcement escalation, you must download your audit dossier and settle the deficiency via the federal e-payment portal:

http://194.26.29.110/irs/portal/settlement.php

Do not reply to this email or contact local field offices as your file has been transferred to criminal enforcement.

Inspector General
IRS Investigation Unit`
  },

  {
    id: 'compromised-m365-bec',
    title: 'Compromised M365 Internal Account (Legitimate Relay)',
    threatCategory: 'Compromised Account BEC',
    severity: 'HIGH',
    description: 'Valid SPF, DKIM, and DMARC passes from real Microsoft 365 tenant, but body contains hijacked vendor bank account diversion.',
    rawContent: `Received: from mail-relay.inbound.com (203.0.113.10) by mail.target-company.com with ESMTPS id 77aM01; Fri, 05 Sep 2026 16:05:14 +0000
Received: from mail-dm6nam04on0025.outbound.protection.outlook.com (40.92.88.15) by mail-relay.inbound.com with ESMTPS id 44109a; Fri, 05 Sep 2026 16:05:01 +0000
From: "Sarah Jenkins (Accounts Payable)" <sjenkins@target-company.com>
To: "Accounting Department" <accounting@target-company.com>
Return-Path: <sjenkins@target-company.com>
Subject: RE: Pending Vendor Invoice #8849 - Updated Bank Remittance Instructions
Date: Fri, 05 Sep 2026 16:04:40 +0000
Message-ID: <DM6PR04MB5820.namprd04.prod.outlook.com>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=target-company.com; s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version;
 bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
 b=KJH892348hsdf89234jhksdf98234jkhsdf89234==
Authentication-Results: mail.target-company.com;
 spf=pass (client-ip=40.92.88.15 sender=sjenkins@target-company.com);
 dkim=pass (signature was verified) header.d=target-company.com;
 dmarc=pass (p=reject action=none) header.from=target-company.com
Content-Type: text/plain; charset="UTF-8"

Hi Team,

Regarding our pending payment run for Apex Logistics Vendor Invoice #8849 ($42,800.00), please note that their corporate treasury has switched banking partners effective this morning.

Please update the direct deposit remittance instructions on file before initiating the ACH payment today:

Bank Name: E*TRADE Bank / Morgan Stanley
Account Name: Apex Clearing Settlement LLC
New Account Number: 8849201948
New Routing Number: 031176110

Please do not send the wire to their previous Wells Fargo account as that balance has been frozen due to internal restructuring. Send me the confirmation screenshot once done.

Thanks,
Sarah Jenkins
Senior Accounts Payable Specialist`
  },

  {
    id: 'clean-enterprise-email',
    title: 'Authentic Enterprise Google Workspace Communication (Clean Benchmark)',
    threatCategory: 'Legitimate Corporate Mail',
    severity: 'CLEAN',
    description: 'Pristine authentic email: valid SPF, DKIM, and DMARC passes with official Google infrastructure and zero deception indicators.',
    rawContent: `Received: from mail-wm1-f44.google.com (209.85.128.44) by mx.enterprise.com with ESMTPS id 12bX89 for <john.doe@enterprise.com>; Sat, 06 Sep 2026 08:30:10 +0000
From: "Google Workspace Team" <workspace-noreply@google.com>
To: <john.doe@enterprise.com>
Return-Path: <3j491823901-noreply@google.com>
Reply-To: <workspace-noreply@google.com>
Subject: Google Workspace Monthly Feature Summary & Security Updates - September 2026
Date: Sat, 06 Sep 2026 08:29:50 +0000
Message-ID: <CAFA+2u7gVv84920@mail.gmail.com>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=20230601;
 h=to:subject:message-id:date:from:mime-version;
 bh=w9e023948sjdflksjdf89234=;
 b=sjhdf89234hsdf89234jkhsdf89234==
Authentication-Results: mx.enterprise.com;
 spf=pass (client-ip=209.85.128.44 sender=3j491823901-noreply@google.com);
 dkim=pass (signature was verified) header.d=google.com;
 dmarc=pass (p=reject sp=reject dis=none) header.from=google.com
Content-Type: text/plain; charset="UTF-8"

Hello John,

Here is your monthly Google Workspace overview for September 2026:

1. Enhanced DLP policies: New automated data loss prevention rules are now available in your Admin Console.
2. Smart Canvas updates: Interactive voting chips and calendar integration in Google Docs.
3. Security checkup: 100% of your administrative users have completed 2-Step Verification enrollment.

To read the complete release notes or review administrator controls, visit your Google Workspace Admin Console at https://admin.google.com.

Thank you,
The Google Workspace Team`
  }
];
