import { useState } from 'react';
import { copyText } from '../api.js';
import { IconCheck, IconCopy } from './Icons.jsx';

export default function CodeBlock({ code, language = 'bash', title }) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    const ok = await copyText(code);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="codeblock">
      <div className="codeblock__bar">
        <span className="codeblock__title">{title || language}</span>
        <button type="button" className="codeblock__copy" onClick={onCopy} aria-label="Copiar código">
          {copied ? <IconCheck width={15} height={15} /> : <IconCopy width={15} height={15} />}
          {copied ? 'Copiado' : 'Copiar'}
        </button>
      </div>
      <pre>
        <code>{code}</code>
      </pre>
    </div>
  );
}
