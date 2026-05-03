// Sistema Experto de Ciberseguridad
// Lógica principal para procesar respuestas y generar recomendaciones

document.getElementById('securityForm').addEventListener('submit', function(e) {
    e.preventDefault();
    
    // Obtener respuestas del formulario
    const formData = new FormData(this);
    const answers = {
        passwords: formData.get('passwords'),
        twoFactor: formData.get('twoFactor'),
        updates: formData.get('updates'),
        vpn: formData.get('vpn'),
        antivirus: formData.get('antivirus'),
        phishing: formData.get('phishing'),
        backup: formData.get('backup'),
        socialMedia: formData.get('socialMedia'),
        appPermissions: formData.get('appPermissions'),
        passwordChange: formData.get('passwordChange')
    };
    
    // Calcular riesgo total
    const riskScore = calculateTotalRisk(answers);
    
    // Obtener nivel de riesgo
    const riskLevel = getRiskLevel(riskScore);
    
    // Obtener recomendaciones aplicables
    const recommendations = getApplicableRecommendations(answers);
    
    // Mostrar resultados
    displayResults(riskScore, riskLevel, recommendations);
});

function displayResults(riskScore, riskLevel, recommendations) {
    // Ocultar formulario y mostrar resultados
    document.querySelector('.questionnaire-section').style.display = 'none';
    const resultsSection = document.getElementById('resultsSection');
    resultsSection.style.display = 'block';
    
    // Actualizar puntuación de riesgo
    const scoreElement = document.getElementById('riskScore');
    const riskLevelElement = document.getElementById('riskLevel');
    
    // Animar el porcentaje
    animateScore(scoreElement, riskScore);
    
    // Establecer nivel de riesgo
    riskLevelElement.textContent = riskLevel.message;
    riskLevelElement.style.color = riskLevel.color;
    
    // Generar tarjetas de recomendación
    const recommendationsContainer = document.getElementById('recommendations');
    recommendationsContainer.innerHTML = '';
    
    // Agregar mensaje general
    const generalAdvice = document.createElement('div');
    generalAdvice.className = `recommendation-card ${getSeverityClass(riskLevel.level)}`;
    generalAdvice.innerHTML = `
        <h4>${riskLevel.message}</h4>
        <p>${riskLevel.advice}</p>
    `;
    recommendationsContainer.appendChild(generalAdvice);
    
    // Ordenar recomendaciones por severidad crítica primero
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    recommendations.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);
    
    // Agregar tarjetas de recomendación
    recommendations.forEach((rec, index) => {
        const card = document.createElement('div');
        card.className = `recommendation-card ${rec.severity}`;
        card.style.animationDelay = `${index * 0.1}s`;
        
        let actionsHTML = '';
        if (rec.actions && rec.actions.length > 0) {
            actionsHTML = '<ul>' + rec.actions.map(action => `<li>${action}</li>`).join('') + '</ul>';
        }
        
        card.innerHTML = `
            <h4>${rec.title}</h4>
            <p>${rec.description}</p>
            ${actionsHTML}
        `;
        
        recommendationsContainer.appendChild(card);
    });
    
    // Scroll hacia los resultados
    resultsSection.scrollIntoView({ behavior: 'smooth' });
}

function getSeverityClass(level) {
    switch(level) {
        case 'extremo':
        case 'alto':
            return 'critical';
        case 'medio':
            return 'medium';
        case 'bajo':
        case 'mínimo':
            return 'low';
        default:
            return 'medium';
    }
}

function animateScore(element, targetScore) {
    let currentScore = 0;
    const increment = targetScore / 60; // Animar en 60 pasos
    
    const interval = setInterval(() => {
        currentScore += increment;
        if (currentScore >= targetScore) {
            currentScore = targetScore;
            clearInterval(interval);
        }
        element.textContent = Math.round(currentScore);
    }, 20);
}

function resetForm() {
    // Mostrar formulario y ocultar resultados
    document.querySelector('.questionnaire-section').style.display = 'block';
    document.getElementById('resultsSection').style.display = 'none';
    
    // Limpiar formulario
    document.getElementById('securityForm').reset();
    
    // Scroll hacia arriba
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Validación para asegurar que se seleccionen todas las opciones
document.getElementById('securityForm').addEventListener('change', function() {
    const formData = new FormData(this);
    const answers = {
        passwords: formData.get('passwords'),
        twoFactor: formData.get('twoFactor'),
        updates: formData.get('updates'),
        vpn: formData.get('vpn'),
        antivirus: formData.get('antivirus'),
        phishing: formData.get('phishing'),
        backup: formData.get('backup'),
        socialMedia: formData.get('socialMedia'),
        appPermissions: formData.get('appPermissions'),
        passwordChange: formData.get('passwordChange')
    };
    
    // Verificar si todas las preguntas están respondidas
    const allAnswered = Object.values(answers).every(answer => answer !== null);
    
    // Habilitar/deshabilitar botón
    const submitBtn = document.querySelector('.btn-submit');
    submitBtn.disabled = !allAnswered;
    submitBtn.style.opacity = allAnswered ? '1' : '0.5';
    submitBtn.style.cursor = allAnswered ? 'pointer' : 'not-allowed';
});

// Inicializar estado del botón al cargar
window.addEventListener('DOMContentLoaded', function() {
    const submitBtn = document.querySelector('.btn-submit');
    submitBtn.disabled = true;
    submitBtn.style.opacity = '0.5';
    submitBtn.style.cursor = 'not-allowed';
});

console.log('🔒 Sistema Experto de Ciberseguridad cargado correctamente');
