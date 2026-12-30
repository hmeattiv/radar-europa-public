const unique=a=>[...new Set(a.filter(Boolean))];
const policies=[
 [/770|606|409|789|1333/,'Wyczerpanie zasobów','Przetwarzanie danych może nadmiernie obciążyć usługę i przerwać jej działanie.','Sprawdź limity zasobów oraz nietypowe wzrosty zużycia pamięci i CPU.'],
 [/89|943/,'Zapytania do bazy','Dane wejściowe mogą zmienić znaczenie zapytania do bazy.','Sprawdź uprawnienia konta aplikacji i nietypowe odczyty bazy.'],
 [/79|352|1021|1236/,'Treść po stronie użytkownika','Otwarcie niezaufanej treści może uruchomić działania w kontekście użytkownika.','Sprawdź, kto dostarcza treści wyświetlane operatorom i jak są one zabezpieczane.'],
 [/22|23|73|59|426|98|434/,'Obsługa plików','Ryzyko dotyczy dostępu do plików i granic uprawnień procesu.','Zweryfikuj uprawnienia usługi do katalogów poza jej obszarem roboczym.'],
 [/322|295|297|319|923/,'Ochrona połączenia','Przesyłane dane mogą trafić do niewłaściwego odbiorcy lub zostać odczytane po drodze.','Sprawdź szyfrowanie i weryfikację tożsamości drugiej strony.'],
 [/256|261|312|798|321|522|598|328|916|326/,'Ochrona sekretów','Dane uwierzytelniające mogą być słabiej chronione, niż zakłada użytkownik.','Ustal, które sekrety mogły być narażone i czy wymagają wymiany.'],
 [/306|288|1390|287|307|290|603|1392|384|613/,'Uwierzytelnianie','Mechanizm potwierdzania tożsamości lub ważności sesji może zawieść.','Przejrzyj logowania i ogranicz dostęp do interfejsów administracyjnych.'],
 [/862|863|284|639|266|732|250|915/,'Kontrola uprawnień','Użytkownik może uzyskać szerszy dostęp, niż przewiduje jego rola.','Porównaj przydzielone role z faktycznym zakresem dostępu do danych.'],
 [/78|94|88|917|502|1336|829/,'Wykonanie instrukcji','Przetworzenie niezaufanych danych może zmienić sposób wykonania programu.','Sprawdź uprawnienia procesu i nietypowe uruchomienia programów potomnych.'],
 [/611|918/,'Odwołania zewnętrzne','Aplikacja może nawiązać nieprzewidziane połączenie lub odczytać zewnętrzny zasób.','Ogranicz dozwolone połączenia wychodzące usługi.'],
 [/190|120|416|122|125|787|824|193|121|197/,'Pamięć i rozmiar danych','Błędna obsługa danych może zakłócić pracę programu. Szczegółowy skutek zależy od błędu.','Sprawdź również kopie biblioteki dostarczane razem z innymi aplikacjami.']
];
function technical(rows){
 const products=unique(rows.map(x=>x.product)).join(', ');
 const ids=rows.map(x=>x.weakness.match(/CWE-(\d+)/)?.[1]).filter(Boolean);
 const risks=policies.filter(([re])=>ids.some(x=>re.source.split('|').includes(x)));
 const labels=unique(risks.map(x=>x[1].toLowerCase()));
 const versions=unique(rows.map(x=>x.versions));
 return [products+' — liczba opisanych podatności: '+rows.length+'. '+(labels.length?'Obszary ryzyka obejmują m.in. '+labels.slice(0,3).join(', ')+'. ':'')+(versions.length===1?'Podatne wersje według CERT: '+versions[0]+'.':'Zakres wersji zależy od CVE. Szczegóły poniżej.'),
 risks[0]?.[2]||'Sprawdź, czy wdrożona wersja i używane funkcje odpowiadają opisowi błędu w komunikacie CERT.',
 'Porównaj wersję '+products+' z poniższym wykazem i potwierdź dostępność poprawki u dostawcy. '+(risks[0]?.[3]||'W razie braku poprawki ogranicz dostęp do objętej błędem funkcji.')];
}
function analyze(r){
 const info=r.info||{}, rows=info.rows||[];
 const text=[r.title,info.lead,r.brief?.[0],info.fact].join(' ');
 const t=r.title+' '+(info.lead||'');
 const category=rows.length?'Podatności':
 /reinstall Windows|update failure/i.test(t)?'Aktualizacje':
 /ransomware|cyberatak|incydent|wyciek|breach|hacked|właman|ukrad|exposed|naruszeni|data theft|attack on/i.test(r.title)?'Incydenty':
 /podatno|luka |luki |flaw|vulnerabilit|CVE-|exploited/i.test(t)?'Podatności':
 /patch|update|poprawk|aktualizacj/i.test(t)?'Aktualizacje':
 /oszust|phishing|malware|fałszyw|scam|kampani|botnet|spyware/i.test(t)?'Kampanie':'Analizy i branża';
 const identifiers=unique([...rows.map(x=>x.cve),...(text.toUpperCase().match(/\b(?:CVE-\d{4}-\d{4,8}|KB\d{6,8})\b/g)||[])]);
 const advice={
 'Incydenty':['Sprawdź, czy organizacja korzysta z opisanej usługi i jakie dane jej przekazuje.','Zweryfikuj zakres incydentu w komunikacie dostawcy i porównaj wskazane daty z własnymi logami.'],
 'Podatności':['O ekspozycji decydują wersja produktu, konfiguracja i dostępność wadliwej funkcji.','Porównaj inwentaryzację z biuletynem dostawcy i ustal dostępność poprawki.'],
 'Kampanie':['Opisana metoda może wymagać ostrzeżenia użytkowników wskazanego kanału.','Porównaj opis kampanii ze zgłoszeniami do zespołu IT.'],
 'Aktualizacje':['Sprawdź, jakich wydań produktu dotyczy zmiana.','Po wdrożeniu zweryfikuj stan instalacji i działanie usługi.'],
 'Analizy i branża':['Materiał ma charakter informacyjny. Brak automatycznej oceny zagrożenia.','Przed zmianą procedur potwierdź, czy materiał odnosi się do Twojej branży lub używanych usług.']};
 const [summary,impact,action]=(r.analysis?[r.analysis.summary,r.analysis.impact,r.analysis.action]:null)||r.brief||(rows.length?technical(rows):[info.lead||info.fact||'',...advice[category]]);
 return {category,summary,impact,action,ids:identifiers,details:r.analysis};
}
const memo=new WeakMap();
function analysis(r){if(!memo.has(r))memo.set(r,analyze(r));return memo.get(r)}
const topics=r=>unique([...r.tags,...analysis(r).ids]);
const datePoland=x=>new Date(x).toLocaleDateString('sv-SE',{timeZone:'Europe/Warsaw'});
function ranked(){
 const end=Date.parse(datePoland(Date.now()));
 return cards.filter(r=>{const days=(end-Date.parse(r.breach?.disclosed))/86400000;return days>=0&&days<90})
 .sort((a,b)=>Number(b.breach.unit==='osób')-Number(a.breach.unit==='osób')||(b.breach.count||0)-(a.breach.count||0));
}
function impactBlock(r){
 const b=r.breach;
 return b?'<div class="advice"><strong>'+esc(b.count?b.count.toLocaleString('pl-PL')+' '+b.unit:'Skala nieznana')+' · '+esc(b.scale)+'</strong><p>'+esc(b.detail)+'</p>'+b.types.map(chip).join('')+'</div>':'';
}
function ranking(rows){
 let prev='';
 return rows.map(r=>{
 const b=r.breach, title=!b.count?'Bez oszacowania':b.unit==='GB'?'Wolumen deklarowany przez grupę':'Osoby objęte incydentem';
 const heading=prev===title?'':'<h3 class="rankTitle">'+title+'</h3>';prev=title;
 return heading+'<button class="rankLine" data-case="'+r.id+'"><span><strong>'+esc(b.count?b.count.toLocaleString('pl-PL')+' '+b.unit:'Brak liczby')+'</strong><small>'+esc(b.scale)+'</small></span><span><b>'+esc(r.name)+'</b><small>'+esc(r.country)+' · '+day(b.disclosed)+'</small></span><span>'+b.types.map(chip).join('')+'<small>'+esc(b.detail)+'</small></span></button>';
 }).join('');
}
function topicOverview(rows){
 const names=['Aktualizacje','Analizy i branża','Incydenty','Kampanie','Podatności'];
 const counts=new Map(names.map(name=>[name,0]));
 for(const r of rows){
   const key=analysis(r).category;
   counts.set(key,(counts.get(key)||0)+1);
 }
 const entries=[['','Wszystkie tematy',rows.length],...names.map(name=>[name,name,counts.get(name)])];
 return '<div class="topic-overview" role="group" aria-label="Filtr tematu">'+entries.map(([key,label,n])=>
   '<button class="topic-button" data-topic-filter="'+esc(key)+'" aria-label="'+esc(label+', '+n+' publikacji')+'" aria-pressed="'+((f.category||'')===key)+'">'+
   esc(label)+' <b>'+n+'</b></button>').join('')+'</div>';
}
function readingList(rows){
 return rows.map(r=>{
  const a=analysis(r);
  const story='<button class="story" data-category="'+esc(a.category)+'" data-news="'+news.indexOf(r)+'">'+
    '<span class="by"><b>'+esc(r.source)+'</b><small>'+clock(r.published)+'</small></span>'+
    '<span class="storyText"><strong>'+esc(r.title)+'</strong><span class="digest">'+esc(a.summary||'Dostępny jest tylko tytuł publikacji.')+'</span></span>'+
    '<span class="labels">'+chip(a.category)+(matched(r).length?pill(true,'CISA KEV'):'')+'</span></button>';
  if(tab!==1||isRead(r))return story;
  return '<div class="story-slot">'+
   '<label class="story-pick"><input type="checkbox" data-select-publication="'+esc(r.url)+'"'+
   ' aria-label="'+esc('Zaznacz publikację „'+r.title+'”')+'"'+
   (selectedPublications.has(r.url)?' checked':'')+'></label>'+story+'</div>';
 }).join('');
}
function analysisCard(r,a){
 const info=r.info||{};
 const rows=info.rows||[];
 if(r.analysis){
   const meta=[r.analysis.model?'Model '+r.analysis.model:'',r.analysis.at?'Wygenerowano '+clock(r.analysis.at):''].filter(Boolean).join(' · ');
   const detailFields={organization:'Organizacja',event_date:'Data',actor:'Przypisanie',attack_type:'Rodzaj zdarzenia',attack_surface:'Powierzchnia',data_types:'Rodzaj danych',scale:'Skala',certainty:'Ocena potwierdzenia przez AI'};
   const facts=Object.entries(detailFields).filter(([k])=>r.analysis[k]).map(([k,label])=>
     '<div><dt>'+label+'</dt><dd>'+esc(r.analysis[k])+'</dd></div>').join('');
   const fallbackImpact=a.impact==='Materiał nie określa skutków dla konkretnego środowiska IT.';
   const fallbackAction=a.action==='Sprawdź, czy materiał dotyczy usług lub produktów używanych w Twojej organizacji.';
   return '<section class="analysis-card has-analysis" aria-labelledby="publicationSummary">'+
     '<h3 id="publicationSummary">Co wygenerowała AI</h3>'+
     (meta?'<p class="analysis-status">'+esc(meta)+'</p>':'')+
     '<p class="review-state">Weryfikacja przez człowieka · brak odnotowanej weryfikacji tej analizy</p>'+
     part('Streszczenie',a.summary)+
     (!fallbackImpact?part('Możliwy skutek dla IT',a.impact):'')+
     (!fallbackAction?'<div class="advice"><strong>Zalecenie AI</strong><p>'+esc(a.action)+'</p></div>':'')+
     (r.analysis.new_information?part('Co jest nowe według AI',r.analysis.new_information):'')+
     (facts?'<details class="article-facts"><summary>Dane wyodrębnione przez AI</summary><dl class="incident-facts">'+facts+'</dl></details>':'')+
     comparisonList(r.analysis)+
   '</section>'+
   (fallbackImpact||fallbackAction?'<section class="standard-note"><h3>Wskazówka Radaru</h3>'+
     (fallbackImpact?'<p>'+esc(a.impact)+'</p>':'')+(fallbackAction?'<p>'+esc(a.action)+'</p>':'')+'</section>':'');
 }
 const heading=r.brief?'Wcześniejsze podsumowanie':rows.length?'Zestawienie Radaru':'Podsumowanie';
 const status=r.brief?'Analiza API jeszcze niedostępna. To wcześniejsze podsumowanie bez metryki modelu.':
   rows.length?'Analiza API jeszcze niedostępna. Zestawienie powstało z tabel CERT Polska.':'Analiza API jeszcze niedostępna.';
 return '<section class="analysis-card" aria-labelledby="publicationSummary"><h3 id="publicationSummary">'+heading+'</h3>'+
   '<p class="analysis-status">'+esc(status)+'</p>'+
   (r.brief||rows.length?'<p class="analysis-summary">'+esc(a.summary)+'</p>'+
     part('Znaczenie dla IT',a.impact)+'<div class="advice"><strong>Co sprawdzić</strong><p>'+esc(a.action)+'</p></div>':
     '<p class="analysis-summary">'+(info.lead||info.fact?'Dostępny materiał wydawcy znajdziesz poniżej.':'Wydawca udostępnił tylko tytuł.')+'</p>')+
   '</section>';
}
function comparisonList(result){
 if(!result?.comparisons?.length)return '';
 return '<h4>Porównanie publikacji przez AI</h4>'+result.comparisons.map(item=>{
   const linkedIndex=news.findIndex(n=>n.url===item.url);
   return '<div class="compare"><b>'+esc(item.relation)+'</b><p>'+esc(item.note)+'</p>'+
     (linkedIndex>=0?'<button class="link" data-news="'+linkedIndex+'">'+esc(news[linkedIndex].title)+'</button>':anchor(item.url,'Publikacja użyta w porównaniu'))+'</div>';
 }).join('');
}
function sourceCard(r){
 const info=r.info||{}, rows=info.rows||[];
 const microsoft=r.url.endsWith('/microsoft-warns-update-failures-may-require-a-windows-reinstall/');
 const evidence=[
   info.lead?['Opis w kanale RSS wydawcy',info.lead]:null,
   info.fact&&info.fact!==info.lead?['Fragment artykułu pobrany automatycznie',info.fact]:null
 ].filter(Boolean);
 const relatedRefs=r.analysis?.comparisons?.length?'<h4>Publikacje użyte w porównaniu</h4>'+
   r.analysis.comparisons.map(item=>{
     const entry=news.find(n=>n.url===item.url);
     return anchor(item.url,entry?entry.source+' · '+entry.title:new URL(item.url).hostname);
   }).join(''):'';
 return '<section class="source-card" aria-labelledby="publicationSources"><h3 id="publicationSources" tabindex="-1">Materiały źródłowe</h3>'+
   '<p class="source-provider">'+esc(r.source)+' · '+esc(clock(r.published))+'</p>'+
   anchor(r.url,'Otwórz artykuł u wydawcy')+
   (microsoft?anchor('https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2','Komunikat Microsoftu o aktualizacjach Windows 11'):'')+
   evidence.map(([label,excerpt])=>'<h4>'+label+'</h4><blockquote>'+esc(excerpt)+'</blockquote>').join('')+
   (rows.length?'<h4>Podatne wersje z tabel CERT Polska</h4>'+rows.map(x=>
     '<div class="vuln"><b>'+esc(x.cve)+'</b> · '+esc(x.product)+'<p>'+esc(x.versions)+'</p><small>'+esc(x.weakness)+'</small></div>').join(''):'')+
   relatedRefs+'</section>';
}
function publication(r){
 const a=analysis(r), id=linked.get(r.url);
 const compared=new Set(r.analysis?.comparisons?.map(item=>item.url)||[]);
 const ids=a.ids.filter(cve=>cve.startsWith('CVE-'));
 const related=news.filter(n=>n!==r&&!compared.has(n.url)&&
   ((id&&linked.get(n.url)===id)||ids.some(cve=>analysis(n).ids.includes(cve)))).slice(0,6);
 show(r.source,'<small>'+clock(r.published)+' · '+esc(a.category)+'</small><h2>'+esc(r.title)+'</h2>'+
   '<button class="link source-jump" data-jump-sources>Pokaż materiały źródłowe</button>'+
   analysisCard(r,a)+sourceCard(r)+
   (matched(r).length?'<section class="source-card"><h3>Publiczny katalog znanych wykorzystywanych podatności</h3>'+enrichment(r)+'</section>':'')+
   (id?'<button class="mainbtn controls" data-case="'+id+'">Karta incydentu · '+esc(cards.find(c=>c.id===id).name)+'</button>':'')+
   (related.length?'<h3>Inne publikacje o tym incydencie lub CVE</h3>'+related.map(n=>'<button class="headline" data-news="'+news.indexOf(n)+'"><small>'+esc(n.source)+'</small>'+esc(n.title)+'</button>').join(''):'')+
   '<p class="read-state"><button class="mini" id="toggleRead">'+(isRead(r)?'Przywróć do publikacji':'Oznacz jako odczytaną')+'</button><small id="readFlag" aria-live="polite"></small></p>');
}
