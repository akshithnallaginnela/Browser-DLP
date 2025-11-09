function checkForSensitiveData(text) {
    const pattern = /netcracker/i;
    if (pattern.test(text)) {
      alert("⚠️ DLP WARNING: The word 'netcracker' was detected in your prompt. Please review for sensitive information.");
      return true;
    }
    return false;
  }
  
  function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
      clearTimeout(timeout);
      timeout = setTimeout(() => func(...args), wait);
    };
  }
  
  function attachListeners() {
    let promptInput = null;
    let lastCheckedText = '';
  
    if (window.location.hostname.includes('chat.openai.com')) {
      const findChatGPTInput = () => {
        return (
          document.querySelector('textarea#prompt-textarea') ||
          document.querySelector('div[contenteditable="true"][data-placeholder]')
        );
      };
    
      promptInput = findChatGPTInput();
    
      if (promptInput) {
        console.log('✅ DLP Demo: Found ChatGPT input field:', promptInput);
    
        if (promptInput.dataset.dlpAttached) {
          console.log('DLP Demo: Already attached.');
          return;
        }
        promptInput.dataset.dlpAttached = 'true';
    
        const checkContent = () => {
          const currentText =
            promptInput.value ||
            promptInput.textContent?.trim() ||
            promptInput.innerText?.trim() ||
            '';
          if (currentText !== lastCheckedText) {
            lastCheckedText = currentText;
            checkForSensitiveData(currentText);
          }
        };
    
        const debouncedCheck = debounce(checkContent, 300);
    
        // Handle both <textarea> and <div contenteditable>
        ['input', 'keyup'].forEach((event) =>
          promptInput.addEventListener(event, debouncedCheck, true)
        );
    
        promptInput.addEventListener('paste', () =>
          setTimeout(checkContent, 100)
        );
    
        console.log('✅ DLP Demo: ChatGPT listeners attached.');
    
        // Re-render detection (ChatGPT frequently destroys/rebuilds input)
        const observerTarget = document.querySelector('main') || document.body;
        const observer = new MutationObserver(() => {
          const newInput = findChatGPTInput();
          if (newInput && !newInput.dataset.dlpAttached) {
            console.log('♻️ DLP Demo: ChatGPT input re-render detected, reattaching...');
            attachListeners();
          }
        });
        observer.observe(observerTarget, { childList: true, subtree: true });
    
        return; // stop after handling ChatGPT
      }
    }
  
    // ✅ --- DEEPSEEK SECTION ---
    if (!promptInput && window.location.hostname.includes('chat.deepseek.com')) {
      promptInput =
        document.querySelector('[data-testid="chat-input"]') ||
        document.querySelector('.ProseMirror[contenteditable="true"]') ||
        document.querySelector('[contenteditable="true"][role="textbox"]') ||
        document.querySelector('textarea[placeholder*="DeepSeek"]') ||
        document.querySelector('textarea[placeholder*="message"]');
  
      if (promptInput) {
        console.log('✅ DLP Demo: Found DeepSeek input field:', promptInput);
  
        if (promptInput.dataset.dlpAttached) {
          console.log('DLP Demo: Already attached.');
          return;
        }
        promptInput.dataset.dlpAttached = 'true';
  
        const checkContent = () => {
          const currentText =
            promptInput.textContent?.trim() ||
            promptInput.innerText?.trim() ||
            promptInput.value ||
            '';
          if (currentText !== lastCheckedText) {
            lastCheckedText = currentText;
            checkForSensitiveData(currentText);
          }
        };
  
        const debouncedCheck = debounce(checkContent, 300);
  
        promptInput.addEventListener('input', debouncedCheck, true);
        promptInput.addEventListener('keyup', debouncedCheck, true);
        promptInput.addEventListener('paste', () =>
          setTimeout(checkContent, 100)
        );
  
        console.log('✅ DLP Demo: DeepSeek listeners attached.');
  
        // Detect re-render for DeepSeek
        const container = promptInput.closest('form') || promptInput.closest('div');
        if (container) {
          const observer = new MutationObserver(() => {
            const newInput =
              document.querySelector('[data-testid="chat-input"]') ||
              document.querySelector('.ProseMirror[contenteditable="true"]') ||
              document.querySelector('[contenteditable="true"][role="textbox"]');
            if (newInput && !newInput.dataset.dlpAttached) {
              console.log('♻️ DLP Demo: Detected DeepSeek input re-render, reattaching...');
              attachListeners();
            }
          });
          observer.observe(container, { childList: true, subtree: true });
        }
  
        return;
      }
    }
    // ✅ --- END DEEPSEEK SECTION ---
  
    
  
    // CLAUDE (unchanged)
    if (!promptInput && window.location.hostname.includes('claude.ai')) {
      promptInput =
        document.querySelector('[data-testid="chat-input"]') ||
        document.querySelector('.ProseMirror[contenteditable="true"]') ||
        document.querySelector('[role="textbox"][contenteditable="true"]');
    }
  
    // GEMINI (unchanged)
    if (!promptInput && window.location.hostname.includes('gemini.google.com')) {
      promptInput = document.querySelector('[contenteditable="true"][data-placeholder]');
    }
  
    // Generic fallback (unchanged)
    if (!promptInput) {
      promptInput =
        document.querySelector('[contenteditable="true"]') ||
        document.querySelector('textarea[tabindex="0"]');
    }
  
    if (promptInput) {
      console.log(`DLP Demo: Found input element on ${window.location.hostname}`, promptInput);
  
      if (promptInput.dataset.dlpAttached) {
        console.log('DLP Demo: Already attached.');
        return;
      }
      promptInput.dataset.dlpAttached = 'true';
  
      const checkContent = () => {
        const currentText = promptInput.value || promptInput.textContent || '';
        if (currentText !== lastCheckedText) {
          lastCheckedText = currentText;
          checkForSensitiveData(currentText);
        }
      };
  
      const debouncedCheck = debounce(checkContent, 300);
  
      promptInput.addEventListener('input', debouncedCheck, true);
      promptInput.addEventListener('keyup', debouncedCheck);
      promptInput.addEventListener('paste', (event) => {
        setTimeout(() => {
          const pastedText = event.clipboardData?.getData('text') || '';
          checkForSensitiveData(pastedText);
          checkContent();
        }, 100);
      });
  
      console.log('DLP Demo: Listeners attached.');
    } else {
      console.warn(`DLP Demo: Prompt input NOT found on ${window.location.hostname}, retrying...`);
      setTimeout(attachListeners, 2000);
    }
  }
  
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', attachListeners);
  } else {
    attachListeners();
  }
  
  setTimeout(attachListeners, 3000);
  console.log('🚀 DLP Demo: Initialized');