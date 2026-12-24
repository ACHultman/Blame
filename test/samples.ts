// Synthetic messages in the shape real providers produce. Addresses are real
// public ones (8.8.8.8, 1.1.1.1) only because documentation ranges would be
// rejected as non-public, which is the behaviour under test elsewhere.
export const PHISH_VIA_GMAIL = `Delivered-To: victim@gmail.com
Received: by 2002:a05:6a10:1234:b0:5a1:22b3:44c5 with SMTP id x12csp123456pxa;
        Tue, 1 Dec 2026 06:14:09 -0800 (PST)
Received: from mail.bulk-sender.example (unknown [8.8.8.8])
        by mx.google.com with ESMTPS id d9si1234567qkg.12.2026.12.01.06.14.08
        for <victim@gmail.com>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 01 Dec 2026 06:14:08 -0800 (PST)
Received-SPF: softfail (google.com: domain of transitioning billing@paypa1-secure.com does not designate 8.8.8.8 as permitted sender) client-ip=8.8.8.8;
Authentication-Results: mx.google.com;
       dkim=fail header.i=@paypa1-secure.com header.s=default;
       spf=softfail (google.com: domain of transitioning billing@paypa1-secure.com does not designate 8.8.8.8 as permitted sender) smtp.mailfrom=billing@paypa1-secure.com;
       dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=paypal.com
Received: from [10.0.0.5] (localhost [127.0.0.1])
	by mail.bulk-sender.example (Postfix) with ESMTP id 4ABCD1234;
	Tue,  1 Dec 2026 14:14:05 +0000 (UTC)
Received: from secure.paypal.com (secure.paypal.com [1.1.1.1])
	by mail.bulk-sender.example with ESMTP; Tue, 1 Dec 2026 14:14:01 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=paypa1-secure.com;
	s=default; t=1796134445; h=from:subject; bh=abc=; b=def=
Return-Path: <billing@paypa1-secure.com>
From: "PayPal Security" <service@paypal.com>
Reply-To: recovery-desk@proton.example
To: victim@gmail.com
Subject: =?UTF-8?B?WW91ciBhY2NvdW50IGlzIGxpbWl0ZWQg4pqg?=
Date: Tue, 1 Dec 2026 14:14:00 +0000
Message-ID: <20261201141400.4ABCD1234@mail.bulk-sender.example>

Dear customer, body text that must be ignored.
Received: from body.example ([9.9.9.9]) by nowhere; Tue, 1 Dec 2026 00:00:00 +0000
`;

export const VIA_OUTLOOK_NO_SPF = `Received: from DB7PR04MB5000.eurprd04.prod.outlook.com (2603:10a6:10:1a::20)
 by AM6PR04MB6000.eurprd04.prod.outlook.com with HTTPS; Wed, 2 Dec 2026 09:30:12 +0000
Received: from AM6EUR05FT010.eop-eur05.prod.protection.outlook.com (2603:10a6:20b:2e:cafe::5a)
 by DB7PR04MB5000.eurprd04.prod.outlook.com (2603:10a6:10:1a::20) with Microsoft SMTP Server; Wed, 2 Dec 2026 09:30:11 +0000
Received: from smtp.sender.example (8.8.8.8) by
 AM6EUR05FT010.mail.protection.outlook.com (10.233.240.115) with Microsoft SMTP
 Server id 15.20.9999.1 via Frontend Transport; Wed, 2 Dec 2026 09:30:10 +0000
Received: from workstation (unknown [192.168.1.44]) by smtp.sender.example; Wed, 2 Dec 2026 09:30:05 +0000
From: Someone <someone@sender.example>
Subject: plain subject
`;

