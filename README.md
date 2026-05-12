# Check-links-
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>فحص الروابط الملغمة - @G21_G2</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            background: #0a0a0a;
            font-family: 'Segoe UI', Tahoma, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .container {
            background: #111;
            border: 1px solid #ff00004d;
            border-radius: 12px;
            padding: 30px;
            width: 100%;
            max-width: 650px;
            box-shadow: 0 0 40px #ff000015;
        }
        .header {
            text-align: center;
            margin-bottom: 25px;
        }
        .header h1 {
            color: #ff0000;
            font-size: 24px;
            letter-spacing: 1px;
            text-shadow: 0 0 10px #ff000060;
        }
        .header .credit {
            color: #888;
            font-size: 14px;
            margin-top: 8px;
        }
        .header .credit a {
            color: #ff0000;
            text-decoration: none;
        }
        .input-group {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }
        input {
            flex: 1;
            min-width: 200px;
            background: #1a1a1a;
            border: 1px solid #333;
            color: #fff;
            padding: 14px 16px;
            border-radius: 8px;
            font-size: 15px;
            outline: none;
            transition: border 0.3s;
        }
        input:focus {
            border-color: #ff0000;
        }
        input::placeholder {
            color: #555;
        }
        button {
            background: #ff0000;
            color: #fff;
            border: none;
            padding: 14px 28px;
            border-radius: 8px;
            font-size: 15px;
            font-weight: bold;
            cursor: pointer;
            transition: background 0.3s;
            white-space: nowrap;
        }
        button:hover {
            background: #cc0000;
        }
        button:disabled {
            background: #555;
            cursor: not-allowed;
        }
        #AliResultDiv {
            background: #1a1a1a;
            border: 1px solid #333;
            border-radius: 8px;
            padding: 16px;
            min-height: 60px;
            color: #ccc;
            font-size: 14px;
            line-height: 1.8;
            word-break: break-all;
            max-height: 400px;
            overflow-y: auto;
        }
        .result-danger {
            border-color: #ff0000 !important;
            color: #ff0000 !important;
        }
        .result-safe {
            border-color: #00ff00 !important;
            color: #00ff00 !important;
        }
        .loader {
            display: inline-block;
            width: 20px;
            height: 20px;
            border: 3px solid #333;
            border-top: 3px solid #ff0000;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            vertical-align: middle;
            margin-right: 8px;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        .stats-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
            margin-top: 10px;
        }
        .stat-item {
            background: #1a1a1a;
            padding: 8px 12px;
            border-radius: 6px;
            font-size: 12px;
            color: #aaa;
        }
        .stat-item span {
            color: #fff;
            font-weight: bold;
        }
        .footer {
            text-align: center;
            margin-top: 20px;
            color: #555;
            font-size: 12px;
        }
        .footer a {
            color: #ff0000;
            text-decoration: none;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>موقع لفحص الروابط الملغمة من اخوكم @G21_G2</h1>
        </div>
        <div class="input-group">
            <input type="text" id="AliUrlInput" placeholder="حط الرابط هنا يالحبيب...">
            <button id="AliScanBtn" onclick="AliScanReal()">فحص</button>
        </div>
        <div id="AliResultDiv">انتظر الرابط...</div>
        <div class="footer">
            صنع بيد <a href="https://t.me/G21_G2" target="_blank">@G21_G2</a>
        </div>
    </div>
    <script>
        const AliApiKey = 'YOUR_VIRUSTOTAL_API_KEY_HERE';

        function AliExtractDomain(AliUrl) {
            try {
                const AliObj = new URL(AliUrl);
                return AliObj.hostname;
            } catch(e) {
                return AliUrl.replace(/^https?:\/\//i, '').split('/')[0];
            }
        }

        async function AliScanReal() {
            const AliInput = document.getElementById('AliUrlInput');
            const AliBtn = document.getElementById('AliScanBtn');
            const AliDiv = document.getElementById('AliResultDiv');
            const AliUrl = AliInput.value.trim();
            
            AliDiv.className = '';
            
            if (!AliUrl) {
                AliDiv.innerHTML = 'يا حمار حط رابط عشان افحصه مو فاضي العب';
                return;
            }

            let AliCleanUrl = AliUrl;
            if (!/^https?:\/\//i.test(AliCleanUrl)) {
                AliCleanUrl = 'https://' + AliCleanUrl;
            }

            try {
                new URL(AliCleanUrl);
            } catch(e) {
                AliDiv.innerHTML = 'الرابط شكله خربان يا الغبي حط رابط صحيح';
                return;
            }

            AliBtn.disabled = true;
            AliDiv.innerHTML = '<span class="loader"></span> جاري الفحص الحقيقي اصبر شوي...';

            const AliDomain = AliExtractDomain(AliCleanUrl);

            try {
                const AliVtRes = await fetch(`https://www.virustotal.com/ui/domains/${AliDomain}`, {
                    headers: { 'Accept': 'application/json' }
                });
                const AliVtData = await AliVtRes.json();

                let AliDetected = 0;
                let AliTotal = 0;
                let AliEngineResults = '';

                if (AliVtData.data && AliVtData.data.attributes && AliVtData.data.attributes.last_analysis_results) {
                    const AliResults = AliVtData.data.attributes.last_analysis_results;
                    const AliEngines = Object.entries(AliResults);
                    AliTotal = AliEngines.length;
                    
                    const AliMalicious = AliEngines.filter(([k,v]) => v.category === 'malicious' || v.category === 'suspicious');
                    AliDetected = AliMalicious.length;

                    if (AliMalicious.length > 0) {
                        AliEngineResults = AliMalicious.map(([k,v]) => `${k}: ${v.result || 'ملغوم'}`).join('<br>');
                    }
                }

                let AliIpInfo = '';
                try {
                    const AliIpRes = await fetch(`https://dns.google/resolve?name=${AliDomain}&type=A`);
                    const AliIpData = await AliIpRes.json();
                    if (AliIpData.Answer && AliIpData.Answer.length > 0) {
                        const AliIp = AliIpData.Answer[0].data;
                        AliIpInfo = `<br>الايبي: <span>${AliIp}</span>`;
                        
                        const AliIpCheck = await fetch(`https://www.virustotal.com/ui/ip_addresses/${AliIp}`, {
                            headers: { 'Accept': 'application/json' }
                        });
                        const AliIpCheckData = await AliIpCheck.json();
                        if (AliIpCheckData.data && AliIpCheckData.data.attributes && AliIpCheckData.data.attributes.last_analysis_stats) {
                            const AliIpStats = AliIpCheckData.data.attributes.last_analysis_stats;
                            AliIpInfo += `<br>سمعة الايبي: <span style="color:#ff0000">${AliIpStats.malicious || 0} ضار</span> من ${Object.values(AliIpStats).reduce((a,b)=>a+b,0)}`;
                        }
                    }
                } catch(e) {}

                let AliFinalHtml = '';
                if (AliDetected > 0) {
                    AliDiv.className = 'result-danger';
                    AliFinalHtml = `ملغوم يا ابن الكلب لا تفتحه ابدا<br>تم كشفه من ${AliDetected} محرك من اصل ${AliTotal}<br><br>`;
                    AliFinalHtml += `<strong>تفاصيل الكشف:</strong><br>${AliEngineResults}`;
                } else if (AliTotal > 0 && AliDetected === 0) {
                    AliDiv.className = 'result-safe';
                    AliFinalHtml = `الرابط نظيف غالبا ما انكشف من اي محرك من ${AliTotal} محرك<br>بس خذ حذرك ترا مب مضمون 100%`;
                } else {
                    AliDiv.className = 'result-safe';
                    AliFinalHtml = `الرابط جديد وما انكشف من قبل غالبا نظيف<br>بس خذ حذرك ترا مب مضمون 100%`;
                }

                AliFinalHtml += `<br><div class="stats-grid">
                    <div class="stat-item">النطاق: <span>${AliDomain}</span></div>
                    <div class="stat-item">تم الكشف: <span style="color:${AliDetected>0?'#ff0000':'#00ff00'}">${AliDetected}/${AliTotal}</span></div>
                </div>`;
                AliFinalHtml += AliIpInfo;

                AliDiv.innerHTML = AliFinalHtml;

            } catch(AliErr) {
                AliDiv.innerHTML = `فشل الفحص من السيرفر حق VirusTotal يمكن محظور عندك جرب شغل VPN يا حمار<br>الخطأ: ${AliErr.message}`;
            }

            AliBtn.disabled = false;
        }

        document.getElementById('AliUrlInput').addEventListener('keypress', function(AliE) {
            if (AliE.key === 'Enter') {
                AliScanReal();
            }
        });
    </script>
</body>
</html>
