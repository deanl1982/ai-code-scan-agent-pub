// Vulnerable React file: Cross-Site Scripting (XSS)
// CWE-79 | OWASP A03:2021 Injection

import React from 'react';

// VULNERABILITY: dangerouslySetInnerHTML with user input
function UserComment({ comment }) {
  return (
    <div dangerouslySetInnerHTML={{ __html: comment.body }} />
  );
}

// VULNERABILITY: Rendering user input into href without validation
function ExternalLink({ url, label }) {
  return (
    <a href={url}>{label}</a>
  );
}

// VULNERABILITY: document.write with user input
function LegacyWidget({ config }) {
  React.useEffect(() => {
    document.write(`<script src="${config.scriptUrl}"></script>`);
  }, [config]);

  return <div id="legacy-widget" />;
}

// VULNERABILITY: eval() with user-controlled data
function DynamicCalculator({ formula }) {
  const result = eval(formula);
  return <span>Result: {result}</span>;
}

// VULNERABILITY: innerHTML assignment
function RichTextDisplay({ html }) {
  const ref = React.useRef(null);
  React.useEffect(() => {
    if (ref.current) {
      ref.current.innerHTML = html;
    }
  }, [html]);

  return <div ref={ref} />;
}

export { UserComment, ExternalLink, LegacyWidget, DynamicCalculator, RichTextDisplay };
