import { createRoot } from 'react-dom/client';
import MultiLevelCollectorBn from './forms/MultiLevelCollectorBn';
import QuickPersonMartyrCardBn from './forms/QuickPersonMartyrCardBn';
import './main.css';

// Put your own organisation's name here.
const SITE_NAME = 'আপনার সংগঠনের নাম';

createRoot(document.getElementById('root')).render(
  <main>
    <header>
      <p>{SITE_NAME}</p>
      <h1>একাত্তরের শহীদের নাম</h1>
    </header>
    <QuickPersonMartyrCardBn />
    <MultiLevelCollectorBn />
  </main>,
);
