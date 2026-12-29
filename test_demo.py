"""Local functional checks in an isolated case folder."""
import io
import os
import tempfile
import time
import unittest
import re
from html.parser import HTMLParser
from pathlib import Path
from collections import Counter
from unittest.mock import patch
import app, monitor, cases, scoring

class Demo(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        target = patch.object(cases, 'HOME_DIR', Path(folder.name))
        target.start()
        self.addCleanup(target.stop)
        cases.init()
        self.client = app.app.test_client()
    def req(self,path,status=200,**kw):
        result = self.client.open(path,base_url=app.BASE,method="POST" if kw else "GET",
                                  headers={"Origin":app.BASE,"X-Skynet":"console"},**kw)
        with result:
            self.assertEqual(result.status_code,status,result.data[:200])
            return result.get_json() if result.is_json else result.data
    def test_control_bindings(self):
        ids=[]
        tabs=[]
        class Controls(HTMLParser):
            def handle_starttag(self,tag,attrs):
                fields=dict(attrs)
                if 'id' in fields:
                    ids.append(fields['id'])
                if 'data-tab' in fields:
                    tabs.append(fields['data-tab'])
        Controls().feed(self.req('/').decode())
        self.assertEqual(len(ids),len(set(ids)))
        self.assertEqual(len(tabs),5)
        script=self.req('/static/ui.js').decode()
        controls=re.findall(r"\$\('([^']+)'\)",script)
        self.assertFalse(set(controls+tabs)-set(ids))
    def test_host(self):
        self.assertIn(b"Skynet",self.req("/"))
        for name in ("ui.js","style.css"):
            self.assertGreater(len(self.req("/static/"+name)),1000)
        self.assertEqual(len(self.req("/api/benchmarks")),6)
        peers,listen,_=monitor.observe()
        print("TCP peers",len(peers),"listeners",len(listen))
        if not peers:
            peers=[dict(app="Example",local="192.0.2.1",port=5000,remote="192.0.2.2",remote_port=443,pid=10,scope="Local / reserved")]
        with patch.dict(monitor.state,connections=peers):
            peer=self.req('/api/live')['connections'][0]
            self.req('/api/flag',json=peer)
        self.assertEqual(len(self.req('/api/cases')),1)
        self.req('/api/flag',400,json={})
        self.assertEqual(self.client.post('/api/score',base_url=app.BASE).status_code,403)
    def test_rules(self):
        streak=Counter()
        for _ in range(3):
            monitor.detect([dict(up=200)]*20+[dict(up=3e6)]*2,{("Browser",2):set(range(40))},streak)
        self.assertEqual(sorted(r['hits'] for r in cases.queue()),[2,3])
    def test_inventory(self):
        csv=b'ip,device,room\n192.0.2.11,LAB-11,Lab\n192.0.2.12,LAB-12,Lab\n'
        self.req('/api/inventory',data={'file':(io.BytesIO(csv),'inventory.csv')})
        self.req('/api/inventory',400,data={'file':(io.BytesIO(csv+csv),'bad.csv')})
        self.assertEqual(self.req('/api/network')['count'],2)
        example=self.req('/api/network?example=1')
        self.assertEqual(example['rows'][0]['name'],'LAB-12')
        self.assertEqual(example['rows'][0]['targets'],3)
        self.assertEqual(self.req('/api/cases'),[])
        path=cases.HOME_DIR/'eve.json'
        path.write_text('historical line\n')
        feed=monitor.Feed()
        with patch.object(monitor,'EVE',str(path)):
            self.assertEqual(feed.read(),'Listening')
            line=b'{"event_type":"alert","src_ip":"192.0.2.11","dest_ip":"192.0.2.12","alert":{"signature":"Example","severity":1}}\n'
            with path.open('ab') as f:
                f.write(b'bad json\n'+line+line[:8])
                f.flush()
                feed.read()
                f.write(line[8:])
                f.flush()
                feed.read()
                self.assertEqual(feed.invalid,1)
                first=self.req('/api/cases')[0]
                self.assertEqual(first['hits'],2)
                self.req('/api/cases/'+str(first['id']),json=dict(status='Resolved'))
                f.write(line)
            feed.read()
            feed.file.close()
        self.assertEqual(len(self.req('/api/cases')),2)
        data=self.req('/api/network')
        self.assertEqual(data['matched'],2)
        self.assertEqual(data['rows'][0]['source'],3)
        self.assertEqual(data['rows'][1]['destination'],3)
        self.req('/api/inventory',data={'clear':'yes'})
        self.assertEqual(self.req('/api/network')['matched'],0)
    def test_model(self):
        start=time.time()
        batch=self.req('/api/score',data={'sample':'yes'})
        self.assertEqual(batch['total'],300)
        print('Flagged',batch['flagged'],'in',round(time.time()-start,1),'seconds')
        ident=self.req('/api/explain',json=dict(token=batch['token'],row=batch['rows'][0]['row']))['id']
        path=f'/api/cases/{ident}'
        self.assertIn('SHAP',self.req(path)['evidence'])
        print('With explanation',round(time.time()-start,1),'seconds')
        item=self.req(path,json=dict(status='Investigating',note='=demo'))
        self.assertEqual(item['history'][0]['status'],'Investigating')
        self.assertIn(b"'=demo",self.req('/cases.csv'))
        self.req('/api/score',400,data={'file':(io.BytesIO(b'foo\n123\n'),'bad.csv')})
        with open(app.C.DATA_DIR/'sample.csv','rb') as f:
            self.assertEqual(self.req('/api/score',data={'file':(f,'data.csv')})['rows'],batch['rows'])

if __name__=='__main__':
    unittest.main(verbosity=2)
