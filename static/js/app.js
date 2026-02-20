document.addEventListener('DOMContentLoaded', function(){
    const imagesInput = document.getElementById('images');
    const previews = document.getElementById('imagePreviews');
    if(!imagesInput) return;
    imagesInput.addEventListener('change', function(e){
        previews.innerHTML = '';
        Array.from(imagesInput.files).forEach(file => {
            const reader = new FileReader();
            reader.onload = function(ev){
                const img = document.createElement('img');
                img.src = ev.target.result;
                img.style.width = '120px';
                img.style.height = 'auto';
                img.style.borderRadius = '6px';
                img.style.boxShadow = '0 4px 12px rgba(0,0,0,0.12)';
                previews.appendChild(img);
            };
            reader.readAsDataURL(file);
        });
    });

    // simple form submit loader
    const form = document.getElementById('emailForm');
    if(form){
        form.addEventListener('submit', function(){
            const btn = form.querySelector('button[type=submit]');
            if(btn){
                btn.disabled = true;
                btn.innerText = 'Analyzing...';
            }
        });
    }
});
