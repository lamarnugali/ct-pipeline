-- =====================================================================
-- 02_seed_domains.sql — the 15 monitored domains
-- 3 countries (SA, AE, QA) x 4 sectors (Education, Telecom, Banking, Aviation)
-- Chosen to give: (1) geographic + sector filters in the dashboard,
-- (2) a mix of public CAs (Let's Encrypt vs commercial DigiCert/Sectigo/
-- GlobalSign/Entrust), (3) small and large sub-domain footprints.
-- =====================================================================
SET search_path TO ct, public;

INSERT INTO domains (domain_name, organization, country_code, country_name, sector) VALUES
  ('uqu.edu.sa',          'Umm Al-Qura University',          'SA', 'Saudi Arabia',          'Education'),
  ('ksu.edu.sa',          'King Saud University',            'SA', 'Saudi Arabia',          'Education'),
  ('stc.com.sa',          'stc',                             'SA', 'Saudi Arabia',          'Telecom'),
  ('alrajhibank.com.sa',  'Al Rajhi Bank',                   'SA', 'Saudi Arabia',          'Banking'),
  ('saudia.com',          'Saudia',                          'SA', 'Saudi Arabia',          'Aviation'),
  ('adpoly.ac.ae',        'Abu Dhabi Polytechnic',           'AE', 'United Arab Emirates',  'Education'),
  ('uaeu.ac.ae',          'United Arab Emirates University', 'AE', 'United Arab Emirates',  'Education'),
  ('etisalat.ae',         'e& (Etisalat)',                   'AE', 'United Arab Emirates',  'Telecom'),
  ('emiratesnbd.com',     'Emirates NBD',                    'AE', 'United Arab Emirates',  'Banking'),
  ('emirates.com',        'Emirates',                        'AE', 'United Arab Emirates',  'Aviation'),
  ('qu.edu.qa',           'Qatar University',                'QA', 'Qatar',                 'Education'),
  ('hbku.edu.qa',         'Hamad Bin Khalifa University',    'QA', 'Qatar',                 'Education'),
  ('ooredoo.qa',          'Ooredoo Qatar',                   'QA', 'Qatar',                 'Telecom'),
  ('qnb.com',             'QNB Group',                       'QA', 'Qatar',                 'Banking'),
  ('qatarairways.com',    'Qatar Airways',                   'QA', 'Qatar',                 'Aviation')
ON CONFLICT (domain_name) DO NOTHING;
