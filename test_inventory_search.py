"""Execute capture search routes against isolated, shared-capture fixtures."""
import re
from datetime import datetime
import sqlite3
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
import inventory_search


class CaptureFilterTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:', check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.create_function('CONCAT', -1, lambda *values: ''.join(map(str, values)))
        self.db.create_function('REGEXP_REPLACE', 3, lambda value, pattern, replacement:
                                re.sub(pattern.replace('[[:space:]', r'[\s'), replacement, value))
        self.db.executescript("""
            CREATE TABLE leads(id INT,is_deleted INT,lead_type TEXT,source_type TEXT,lead_status TEXT,address TEXT,location TEXT,Property_locationUrl TEXT,building_facing TEXT);
            CREATE TABLE monthly_inventory_books(id INT,book_month TEXT,category TEXT);
            CREATE TABLE monthly_inventory_entries(id INT,book_id INT,is_deleted INT,inventory_status TEXT,address TEXT,location TEXT,Property_locationUrl TEXT,building_facing TEXT);
            INSERT INTO leads VALUES
            (1,0,'seller',NULL,'Available','A','Delhi',NULL,NULL),
            (2,0,'seller',NULL,'Available','B','Delhi','map','  '),
            (3,0,'seller',NULL,'Available','C','Delhi','  ','East'),
            (4,0,'seller',NULL,'Available','D','Delhi',NULL,'');
            INSERT INTO monthly_inventory_books VALUES(1,'2026-11-01','residential_sale');
            INSERT INTO monthly_inventory_entries VALUES
            (10,1,0,'Available','A','Delhi','shared-map','West'),
            (11,1,0,'Available','E','Delhi','monthly-map','South');
        """)

        self.db.executescript("""
            ALTER TABLE leads ADD COLUMN floor TEXT DEFAULT 'FF';
            ALTER TABLE leads ADD COLUMN name TEXT DEFAULT 'Owner';
            ALTER TABLE leads ADD COLUMN phone TEXT DEFAULT '9999999999';
            ALTER TABLE monthly_inventory_entries ADD COLUMN floor TEXT DEFAULT 'FF';
            ALTER TABLE monthly_inventory_entries ADD COLUMN owner_name TEXT DEFAULT 'Owner';
            ALTER TABLE monthly_inventory_entries ADD COLUMN phone TEXT DEFAULT '9999999999';
        """)

        class Cursor:
            def execute(cursor, sql, args=()):
                sql = re.sub(r'CONVERT\((\w+\.\w+|%s) USING utf8mb4\) COLLATE utf8mb4_unicode_ci', r'\1', sql)
                cursor.result = self.db.execute(sql.replace('%s', '?'), args)

            def fetchone(cursor):
                return dict(cursor.result.fetchone())

            def fetchall(cursor):
                return [dict(row) for row in cursor.result.fetchall()]

        class Connection:
            def cursor(connection):
                return Cursor()

        @contextmanager
        def get_db():
            yield Connection()

        self.user = {'id': 7, 'username': 'vsawariya'}
        router = APIRouter()
        inventory_search.register_routes(router, {
            'get_current_user': lambda: self.user,
            'get_db': get_db,
            'attach_current_assignees': lambda *_: None,
            'apply_lead_masking_batch': lambda cursor, rows, user: rows,
            '_get_floor_pricing_map': lambda *_: {},
        })
        app = FastAPI()
        app.include_router(router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def test_captured_and_missing_filters(self):
        expected = {
            'location_captured': [1, 2, 11],
            'direction_captured': [1, 3, 11],
            'location_missing': [3, 4],
            'direction_missing': [2, 4],
        }
        with patch.object(inventory_search, 'address_order_sql', return_value='id'), \
                patch.object(inventory_search, 'hydrate_captures'):
            for capture_filter, ids in expected.items():
                with self.subTest(capture_filter=capture_filter):
                    response = self.client.get('/inventory-search', params={'capture_filter': capture_filter})
                    self.assertEqual(response.status_code, 200, response.text)
                    result = response.json()
                    self.assertEqual(sorted(item['record']['id'] for item in result['items']), ids)
                    self.assertEqual(result['total'], len(ids))
                    self.assertFalse(result['has_more'])

    def test_source_filters(self):
        self.db.executescript("""
            INSERT INTO monthly_inventory_books VALUES
            (2,'2026-12-01','residential_sale'),(3,'2027-01-01','residential_sale');
            INSERT INTO monthly_inventory_entries(id,book_id,is_deleted,inventory_status,address,location,Property_locationUrl,building_facing) VALUES
            (12,2,0,'Available','A','Delhi',NULL,NULL),
            (13,2,0,'Available','F','Delhi',NULL,NULL),
            (14,2,0,'Available','F','Delhi',NULL,NULL),
            (15,3,0,'Available','A','Delhi',NULL,NULL);
        """)
        cases = [
            ({'lead_type': 'sale'}, [1, 2, 3, 4, 11, 14]),
            ({'inventory_source': '', 'lead_type': 'sale'}, [1, 2, 3, 4, 11, 14]),
            ({'inventory_source': 'inventory'}, [1, 2, 3, 4]),
            ({'inventory_source': 'current_month'}, [12, 14]),
            ({'inventory_source': 'current_month', 'capture_filter': 'location_captured'}, [12]),
            ({'inventory_source': 'current_month', 'capture_filter': 'direction_captured'}, [12]),
            ({'inventory_source': 'current_month', 'lead_type': 'sale', 'locations': ['Delhi']}, [12, 14]),
            ({'inventory_source': 'current_month', 'lead_type': 'rent'}, []),
        ]
        with patch.object(inventory_search, 'datetime') as clock, patch.object(inventory_search, 'address_order_sql', return_value='id'), patch.object(inventory_search, 'hydrate_captures'):
            clock.now.return_value = datetime(2026, 12, 31, 23, 59)
            for params, ids in cases:
                with self.subTest(params=params):
                    response = self.client.get('/inventory-search', params=params)
                    self.assertEqual(response.status_code, 200, response.text)
                    result = response.json()
                    self.assertEqual(sorted(item['record']['id'] for item in result['items']), ids)
                    self.assertEqual(result['total'], len(ids))
            clock.now.return_value = datetime(2027, 1, 1)
            result = self.client.get('/inventory-search', params={'inventory_source': 'current_month'}).json()
            self.assertEqual([item['record']['id'] for item in result['items']], [15])
            clock.now.return_value = datetime(2027, 2, 1)
            self.assertEqual(self.client.get('/inventory-search', params={'inventory_source': 'current_month'}).json()['total'], 1)
            self.assertEqual(str(clock.now.call_args.args[0]), 'Asia/Kolkata')

    def test_latest_uploaded_month_when_calendar_month_missing(self):
        self.db.executescript("""
            INSERT INTO monthly_inventory_books VALUES
            (2,'2027-01-01','residential_sale'),
            (3,'2026-10-01','residential_rent');
            INSERT INTO monthly_inventory_entries(id,book_id,is_deleted,inventory_status,address,location) VALUES
            (12,2,0,'Available','A','Delhi'),
            (13,2,0,'Available','F','Delhi'),
            (14,3,0,'Available','R','Delhi');
        """)
        with patch.object(inventory_search, 'datetime') as clock, patch.object(inventory_search, 'address_order_sql', return_value='id'), patch.object(inventory_search, 'hydrate_captures'):
            for now, expected in [
                (datetime(2026, 11, 1), [10, 11, 14]),
                (datetime(2026, 12, 1), [12, 13, 14]),
                (datetime(2027, 2, 1), [12, 13, 14]),
            ]:
                clock.now.return_value = now
                with self.subTest(now=now):
                    response = self.client.get('/inventory-search', params={'inventory_source': 'current_month'})
                    self.assertEqual(response.status_code, 200, response.text)
                    result = response.json()
                    self.assertEqual(sorted(item['record']['id'] for item in result['items']), expected)
                    self.assertEqual(result['total'], len(expected))
            # A search that misses the selected book must not resurrect an older book.
            result = self.client.get('/inventory-search', params={'inventory_source': 'current_month', 'address': 'E'}).json()
            self.assertEqual(result['total'], 0)
            self.db.execute('DELETE FROM monthly_inventory_books')
            self.assertEqual(self.client.get('/inventory-search', params={'inventory_source': 'current_month'}).json()['total'], 0)

    def test_latest_book_sale_missing_location_with_location_variants(self):
        self.db.executescript("""
            INSERT INTO monthly_inventory_entries(id,book_id,is_deleted,inventory_status,address,location) VALUES
            (20,1,0,'Available','G1','GK-1'),
            (21,1,0,'Available','G2','GK1'),
            (22,1,0,'Available','G3','GK 1'),
            (23,1,0,'Available','G4','GK 2'),
            (24,1,0,'Sold','G5','GK 1');
            INSERT INTO leads(id,is_deleted,lead_type,lead_status,address,location,Property_locationUrl) VALUES
            (25,0,'seller','Available','G3','GK 1','saved-map');
        """)
        with patch.object(inventory_search, 'datetime') as clock, patch.object(inventory_search, 'address_order_sql', return_value='id'), patch.object(inventory_search, 'hydrate_captures'):
            clock.now.return_value = datetime(2026, 12, 6)
            params = {'inventory_source': 'current_month', 'lead_type': 'sale',
                      'capture_filter': 'location_missing', 'locations': ['GK 1']}
            response = self.client.get('/inventory-search', params=params)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(sorted(item['record']['id'] for item in response.json()['items']), [20, 21])
            self.assertEqual(response.json()['total'], 2)
            params.pop('locations')
            params['location'] = 'GK 1'
            self.assertEqual(self.client.get('/inventory-search', params=params).json()['total'], 2)

    def test_separate_floors_and_duplicate_owner(self):
        self.db.executescript("""
            INSERT INTO leads(id,is_deleted,lead_type,lead_status,address,location,floor,name,phone) VALUES
            (20,0,'seller','Available','E-9/21','Vasant Vihar','FF','Rajesh','9810014771'),
            (21,0,'seller','Available','E-9/21','Vasant Vihar','SF','Second','9810014772'),
            (22,0,'seller','Available','E-9/21','Vasant Vihar','TF','Third','9810014773'),
            (23,0,'seller','Available','E-9/21','Vasant Vihar','FF','Co-owner','9810014774');
        """)
        with patch.object(inventory_search, 'address_order_sql', return_value='id'), patch.object(inventory_search, 'hydrate_captures'):
            result = self.client.get('/inventory-search', params={'inventory_source':'inventory','locations':['Vasant Vihar']}).json()
            self.assertEqual(sorted(item['record']['id'] for item in result['items']), [21,22,23])
            self.assertEqual(result['total'], 3)

    def test_invalid_filter_and_access(self):
        self.assertEqual(self.client.get('/inventory-search', params={'inventory_source': 'invalid'}).status_code, 422)
        self.assertEqual(self.client.get('/inventory-search', params={'capture_filter': 'invalid'}).status_code, 422)
        self.user['username'] = 'someone_else'
        self.assertEqual(self.client.get('/inventory-search', params={'capture_filter': 'location_captured'}).status_code, 403)


if __name__ == '__main__':
    unittest.main()
