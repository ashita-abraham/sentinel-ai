import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { HttpApiClient } from './api/httpClient';
import { App } from './App';
import './index.css';

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');

const client = new HttpApiClient();

createRoot(root).render(
  <StrictMode>
    <App client={client} />
  </StrictMode>,
);
