// Base de conocimiento y reglas para el sistema experto de ciberseguridad

const securityRules = {
    // Reglas de contraseñas débiles
    weakPasswords: {
        condition: (answers) => answers.passwords === 'weak',
        risk: 25,
        recommendation: {
            title: '❌ Contraseñas Débiles Detectadas',
            severity: 'critical',
            description: 'Las contraseñas débiles son el vector de ataque más común. Esto representa un alto riesgo de comprometer tus cuentas.',
            actions: [
                'Cambia todas tus contraseñas débiles inmediatamente',
                'Utiliza contraseñas con al menos 12 caracteres',
                'Incluye mayúsculas, minúsculas, números y símbolos (!@#$%^&*)',
                'Considera usar un gestor de contraseñas como Bitwarden, 1Password o LastPass',
                'Nunca reutilices contraseñas en diferentes sitios'
            ]
        }
    },

    mediumPasswords: {
        condition: (answers) => answers.passwords === 'medium',
        risk: 5,
        recommendation: {
            title: '⚠️ Contraseñas Moderadas - Mejora Necesaria',
            severity: 'high',
            description: 'Tus contraseñas pueden ser más fuertes. Agregar símbolos especiales las haría más resistentes a ataques.',
            actions: [
                'Actualiza tus contraseñas para incluir símbolos especiales',
                'Aumenta la longitud a 12+ caracteres',
                'Prueba un gestor de contraseñas para generar contraseñas complejas'
            ]
        }
    },

    strongPasswords: {
        condition: (answers) => answers.passwords === 'strong',
        risk: -5,
        recommendation: {
            title: '✅ Contraseñas Fuertes',
            severity: 'low',
            description: 'Excelente prática de seguridad. Mantén esta disciplina.',
            actions: [
                'Continúa usando contraseñas complejas',
                'Actualízalas cada 3-6 meses',
                'Usa un gestor de contraseñas para mantener un registro seguro'
            ]
        }
    },

    // Reglas de autenticación de dos factores
    noTwoFactor: {
        condition: (answers) => answers.twoFactor === 'no',
        risk: 20,
        recommendation: {
            title: '❌ Sin Autenticación de Dos Factores',
            severity: 'critical',
            description: '2FA es una capa adicional de seguridad que protege tus cuentas incluso si la contraseña es comprometida.',
            actions: [
                'Habilita 2FA en todas las cuentas importantes (email, redes sociales, banca)',
                'Prefiere autenticadores de software (Google Authenticator, Authy, Microsoft Authenticator)',
                'Como alternativa, usa claves de seguridad físicas (YubiKey)',
                'Guarda los códigos de recuperación en un lugar seguro',
                'Comienza con Gmail, Facebook y tu correo de banco'
            ]
        }
    },

    someTwoFactor: {
        condition: (answers) => answers.twoFactor === 'some',
        risk: 3,
        recommendation: {
            title: '⚠️ 2FA Parcialmente Implementado',
            severity: 'high',
            description: 'Buen comienzo, pero necesitas expandir 2FA a todas tus cuentas críticas.',
            actions: [
                'Identifica todas las cuentas que falta proteger con 2FA',
                'Prioriza email, banca y trabajo',
                'Habilita 2FA en el resto de cuentas importantes'
            ]
        }
    },

    allTwoFactor: {
        condition: (answers) => answers.twoFactor === 'all',
        risk: -8,
        recommendation: {
            title: '✅ Autenticación de Dos Factores Activa',
            severity: 'low',
            description: 'Excelente decisión de seguridad. Estás bien protegido contra acceso no autorizado.',
            actions: [
                'Mantén tus dispositivos autenticadores seguros',
                'Respalda tus códigos de recuperación en un lugar seguro'
            ]
        }
    },

    // Reglas de actualizaciones
    neverUpdates: {
        condition: (answers) => answers.updates === 'never',
        risk: 22,
        recommendation: {
            title: '❌ Actualizaciones Desatendidas',
            severity: 'critical',
            description: 'Las actualizaciones parchean vulnerabilidades conocidas. No actualizarse te deja expuesto a exploits activos.',
            actions: [
                'Habilita actualizaciones automáticas en Windows, macOS o Linux',
                'Actualiza regularmente navegadores y aplicaciones',
                'Las vulnerabilidades sin parchear son fáciles de explotar',
                'Programa un día mensual para revisar y instalar actualizaciones'
            ]
        }
    },

    sometimesUpdates: {
        condition: (answers) => answers.updates === 'sometimes',
        risk: 4,
        recommendation: {
            title: '⚠️ Actualizaciones Inconsistentes',
            severity: 'medium',
            description: 'Necesitas ser más consistente con las actualizaciones de seguridad.',
            actions: [
                'Habilita actualizaciones automáticas cuando sea posible',
                'Establece recordatorios mensuales para verificar actualizaciones',
                'No ignores advertencias de actualización'
            ]
        }
    },

    alwaysUpdates: {
        condition: (answers) => answers.updates === 'always',
        risk: -6,
        recommendation: {
            title: '✅ Política de Actualizaciones Excelente',
            severity: 'low',
            description: 'Mantienes tu sistema protegido contra vulnerabilidades conocidas. Excelente práctica.',
            actions: [
                'Continúa con esta disciplina',
                'Considera parchear también software de terceros'
            ]
        }
    },

    // Reglas de VPN
    noVPN: {
        condition: (answers) => answers.vpn === 'no',
        risk: 15,
        recommendation: {
            title: '❌ Sin VPN en WiFi Público',
            severity: 'high',
            description: 'Las redes WiFi públicas son especialmente vulnerables. El tráfico sin encriptar puede ser interceptado.',
            actions: [
                'Instala una VPN confiable (ProtonVPN, Mullvad, CyberGhost)',
                'Actívala siempre que uses redes WiFi públicas',
                'Nunca hagas transacciones bancarias sin VPN en WiFi público',
                'Considera usar tu hotspot móvil en lugar de WiFi público'
            ]
        }
    },

    sometimesVPN: {
        condition: (answers) => answers.vpn === 'sometimes',
        risk: 2,
        recommendation: {
            title: '⚠️ Uso de VPN Inconsistente',
            severity: 'medium',
            description: 'Estás en el camino correcto, pero necesitas usar VPN consistentemente.',
            actions: [
                'Confígura tu VPN para conectarse automáticamente',
                'Usa siempre VPN en redes públicas o compartidas'
            ]
        }
    },

    alwaysVPN: {
        condition: (answers) => answers.vpn === 'always',
        risk: -7,
        recommendation: {
            title: '✅ VPN Utilizada Correctamente',
            severity: 'low',
            description: 'Excelente protección en redes públicas. Tu privacidad está bien cuidada.',
            actions: [
                'Mantén esta práctica',
                'Verifica periódicamente que tu VPN esté activa'
            ]
        }
    },

    // Reglas de antivirus
    noAntivirus: {
        condition: (answers) => answers.antivirus === 'none',
        risk: 24,
        recommendation: {
            title: '❌ Sin Protección Antivirus',
            severity: 'critical',
            description: 'La falta de antivirus es un riesgo grave. Necesitas protección contra malware, ransomware y otras amenazas.',
            actions: [
                'Instala antivirus inmediatamente',
                'Windows: Windows Defender (integrado) es adecuado, o Avast/AVG gratuitos',
                'macOS: Considera ClamXav o Malwarebytes',
                'Linux: ClamAV es una buena opción',
                'Habilita escaneos automáticos regulares',
                'Considera Malwarebytes como complemento premium'
            ]
        }
    },

    basicAntivirus: {
        condition: (answers) => answers.antivirus === 'basic',
        risk: 3,
        recommendation: {
            title: '⚠️ Protección Antivirus Básica',
            severity: 'medium',
            description: 'Tienes protección, pero podrías mejorar.',
            actions: [
                'Asegúrate de que el antivirus esté siempre activo',
                'Ejecuta escaneos completos semanalmente',
                'Mantén el antivirus actualizado',
                'Considera agregar Malwarebytes para protección adicional'
            ]
        }
    },

    advancedAntivirus: {
        condition: (answers) => answers.antivirus === 'advanced',
        risk: -8,
        recommendation: {
            title: '✅ Protección Antivirus Avanzada',
            severity: 'low',
            description: 'Estás bien protegido contra malware y amenazas de software malicioso.',
            actions: [
                'Mantén actualizado tu software de protección',
                'Continúa realizando escaneos periódicos'
            ]
        }
    },

    // Reglas de phishing
    noPhishingCheck: {
        condition: (answers) => answers.phishing === 'no',
        risk: 18,
        recommendation: {
            title: '❌ Sin Verificación de Enlaces Sospechosos',
            severity: 'critical',
            description: 'Hacer clic en enlaces maliciosos es como abrir la puerta a atacantes. El phishing es una amenaza principal.',
            actions: [
                'Desarrolla hábito de verificar URLs antes de hacer clic',
                'Pasa el cursor sobre enlaces para ver la URL real',
                'Busca errores de ortografía en dominios (amazon.com vs am4zon.com)',
                'Nunca hagas clic en enlaces de correos inesperados',
                'Accede directamente a sitios escribiendo la URL en la barra de direcciones',
                'Usa extensiones anti-phishing como uBlock Origin'
            ]
        }
    },

    sometimesPhishingCheck: {
        condition: (answers) => answers.phishing === 'sometimes',
        risk: 3,
        recommendation: {
            title: '⚠️ Verificación Ocasional de Enlaces',
            severity: 'medium',
            description: 'Buen inicio, pero necesitas ser más consistente para evitar ataques de phishing.',
            actions: [
                'Desarrolla el hábito de SIEMPRE verificar antes de hacer clic',
                'Desconfía de urgencia artificial en mensajes',
                'Verifica remitentes de correo cuidadosamente'
            ]
        }
    },

    alwaysPhishingCheck: {
        condition: (answers) => answers.phishing === 'always',
        risk: -7,
        recommendation: {
            title: '✅ Verificación Rigurosa de Enlaces',
            severity: 'low',
            description: 'Excelente conciencia de seguridad. Estás bien protegido contra phishing.',
            actions: [
                'Mantén esta vigilancia',
                'Comparte tus conocimientos con otros'
            ]
        }
    },

    // Reglas de backups
    noBackup: {
        condition: (answers) => answers.backup === 'no',
        risk: 20,
        recommendation: {
            title: '❌ Sin Copias de Seguridad',
            severity: 'critical',
            description: 'Sin backups, una falla de hardware o ataque de ransomware significa pérdida permanente de datos.',
            actions: [
                'Establece un plan de backup inmediatamente',
                'Usa múltiples métodos: disco externo + nube',
                'Servicios de nube: Google Drive, OneDrive, iCloud, Dropbox',
                'Sigue la regla 3-2-1: 3 copias, 2 medios diferentes, 1 fuera de sitio',
                'Automatiza los backups para que ocurran regularmente',
                'Prueba regularmente que tus backups se pueden restaurar'
            ]
        }
    },

    occasionalBackup: {
        condition: (answers) => answers.backup === 'occasionally',
        risk: 4,
        recommendation: {
            title: '⚠️ Backups Ocasionales',
            severity: 'medium',
            description: 'Los backups ocasionales son mejor que nada, pero podrías perder datos entre copias.',
            actions: [
                'Automatiza tus backups para que se ejecuten semanalmente',
                'Configura backups en la nube automáticos',
                'Establece recordatorios para backups manuales si es necesario'
            ]
        }
    },

    regularBackup: {
        condition: (answers) => answers.backup === 'regular',
        risk: -6,
        recommendation: {
            title: '✅ Backups Regulares Implementados',
            severity: 'low',
            description: 'Excelente gestión de datos. Estás protegido contra pérdida de información.',
            actions: [
                'Mantén tu estrategia de backup actual',
                'Verifica periódicamente que los backups son accesibles',
                'Considera implementar backups 3-2-1 si aún no lo has hecho'
            ]
        }
    },

    // Reglas de privacidad en redes sociales
    exposedSocialMedia: {
        condition: (answers) => answers.socialMedia === 'exposed',
        risk: 16,
        recommendation: {
            title: '❌ Privacidad de Redes Sociales Comprometida',
            severity: 'high',
            description: 'Compartir todo públicamente expone tu información personal a atacantes y facilitadores de ingeniería social.',
            actions: [
                'Cambia todos tus perfiles a privados',
                'Revisa y limita lo que compartes públicamente',
                'Ajusta configuración de privacidad en Facebook, Instagram, LinkedIn',
                'No publiques información sensible: ubicación en tiempo real, números de teléfono',
                'Utiliza contraseñas diferentes para cada red social',
                'Desactiva rastreo de ubicación en tus dispositivos'
            ]
        }
    },

    partialSocialMedia: {
        condition: (answers) => answers.socialMedia === 'partial',
        risk: 2,
        recommendation: {
            title: '⚠️ Privacidad de Redes Sociales Parcial',
            severity: 'medium',
            description: 'Tienes algunos ajustes de privacidad, pero necesitas mejorar.',
            actions: [
                'Haz un audit completo de tus perfiles públicos',
                'Limita quién puede ver tus publicaciones',
                'Desactiva etiquetado automático en fotos',
                'Revisa solicitudes de amistad antes de aceptar'
            ]
        }
    },

    protectedSocialMedia: {
        condition: (answers) => answers.socialMedia === 'protected',
        risk: -6,
        recommendation: {
            title: '✅ Privacidad de Redes Sociales Protegida',
            severity: 'low',
            description: 'Excelente control de privacidad en redes sociales. Minimizas tu exposición de datos.',
            actions: [
                'Continúa siendo selectivo con lo que compartes',
                'Revisa regularmente tus configuraciones de privacidad'
            ]
        }
    },

    // Reglas de permisos de aplicaciones
    noAppPermissions: {
        condition: (answers) => answers.appPermissions === 'no',
        risk: 14,
        recommendation: {
            title: '❌ Permisos de Aplicaciones no Verificados',
            severity: 'high',
            description: 'Las aplicaciones maliciosas pueden solicitar permisos excesivos para acceder a datos sensibles.',
            actions: [
                'Revisa los permisos antes de instalar cualquier aplicación',
                'Sospecha de aplicaciones que solicitan acceso a cámara, micrófono o contactos sin justificación',
                'En Android: Usa "Información de la aplicación" para limitar permisos por categoría',
                'En iOS: Verifica permisos en Ajustes > Privacidad',
                'Descarga solo de tiendas oficiales (Google Play, App Store)',
                'Lee las críticas y revisa desarrollador antes de instalar'
            ]
        }
    },

    sometimesAppPermissions: {
        condition: (answers) => answers.appPermissions === 'sometimes',
        risk: 2,
        recommendation: {
            title: '⚠️ Verificación de Permisos Ocasional',
            severity: 'medium',
            description: 'Buen inicio, pero debes verificar consistentemente todos los permisos.',
            actions: [
                'Desarrolla el hábito de SIEMPRE revisar permisos',
                'Rechaza permisos que no sean necesarios',
                'Revisa regularmente qué aplicaciones tienen qué permisos'
            ]
        }
    },

    alwaysAppPermissions: {
        condition: (answers) => answers.appPermissions === 'always',
        risk: -6,
        recommendation: {
            title: '✅ Verificación de Permisos Consistente',
            severity: 'low',
            description: 'Excelente práctica. Proteges tu información personal limitando acceso de aplicaciones.',
            actions: [
                'Mantén esta vigilancia',
                'Revisa periódicamente qué permisos tienes otorgados'
            ]
        }
    },

    // Reglas de cambio de contraseñas
    neverChangePassword: {
        condition: (answers) => answers.passwordChange === 'never',
        risk: 17,
        recommendation: {
            title: '❌ Nunca Cambias Contraseñas',
            severity: 'high',
            description: 'Si una contraseña se ve comprometida, cambiarla regularmente limita el tiempo de exposición.',
            actions: [
                'Establece un calendario para cambiar contraseñas cada 3-6 meses',
                'Especialmente crítico: email, banca, trabajo',
                'Usa un gestor de contraseñas para generar nuevas contraseñas',
                'Guarda contraseñas antiguas para recordar cuáles no reutilizar',
                'Cambia contraseñas inmediatamente después de una brecha de datos'
            ]
        }
    },

    yearlyPasswordChange: {
        condition: (answers) => answers.passwordChange === 'yearly',
        risk: 3,
        recommendation: {
            title: '⚠️ Cambio de Contraseñas Anual',
            severity: 'medium',
            description: 'Una vez al año es mejor que nunca, pero es poco frecuente para cuentas críticas.',
            actions: [
                'Aumenta la frecuencia a cada 3-6 meses',
                'Especialmente importante después de usar WiFi público',
                'Cambia inmediatamente después de cualquier sospecha de compromiso'
            ]
        }
    },

    quarterlyPasswordChange: {
        condition: (answers) => answers.passwordChange === 'quarterly',
        risk: -7,
        recommendation: {
            title: '✅ Cambio de Contraseñas Regular',
            severity: 'low',
            description: 'Excelente práctica de seguridad. Limitas el impacto de brechas potenciales.',
            actions: [
                'Continúa con este calendario',
                'Usa contraseñas complejas y únicas cada vez',
                'Considera el cambio después de eventos de seguridad'
            ]
        }
    }
};

// Reglas adicionales de contexto general
const contextualRules = {
    extremeRisk: {
        condition: (riskScore) => riskScore >= 80,
        level: 'extremo',
        color: '#dc3545',
        message: '🚨 RIESGO EXTREMADAMENTE ALTO - Requiere acción inmediata',
        advice: 'Tu sistema está gravemente comprometido. Implementa las recomendaciones críticas de inmediato.'
    },

    highRisk: {
        condition: (riskScore) => riskScore >= 60 && riskScore < 80,
        level: 'alto',
        color: '#fd7e14',
        message: '⚠️ RIESGO ALTO - Requiere atención urgente',
        advice: 'Necesitas mejorar significativamente tu postura de seguridad.'
    },

    mediumRisk: {
        condition: (riskScore) => riskScore >= 40 && riskScore < 60,
        level: 'medio',
        color: '#ffc107',
        message: '⚡ RIESGO MEDIO - Se recomienda mejorar',
        advice: 'Tienes algunas vulnerabilidades importantes que necesitan atención.'
    },

    lowRisk: {
        condition: (riskScore) => riskScore >= 20 && riskScore < 40,
        level: 'bajo',
        color: '#28a745',
        message: '✅ RIESGO BAJO - Buena postura de seguridad',
        advice: 'Mantén tus prácticas actuales y continúa mejorando.'
    },

    minimalRisk: {
        condition: (riskScore) => riskScore < 20,
        level: 'mínimo',
        color: '#20c997',
        message: '🔒 RIESGO MÍNIMO - Excelente postura de seguridad',
        advice: 'Excelente trabajo. Continúa manteniendo estas buenas prácticas.'
    }
};

// Función para obtener todas las recomendaciones aplicables
function getApplicableRecommendations(answers) {
    const recommendations = [];
    
    for (const key in securityRules) {
        const rule = securityRules[key];
        if (rule.condition(answers)) {
            recommendations.push({
                ...rule.recommendation,
                riskValue: rule.risk
            });
        }
    }
    
    return recommendations;
}

// Función para calcular el riesgo total
function calculateTotalRisk(answers) {
    let riskScore = 50; // Base neutral
    
    for (const key in securityRules) {
        const rule = securityRules[key];
        if (rule.condition(answers)) {
            riskScore += rule.risk;
        }
    }
    
    // Limitar el riesgo entre 0 y 100
    return Math.max(0, Math.min(100, riskScore));
}

// Función para obtener el nivel de riesgo
function getRiskLevel(riskScore) {
    for (const key in contextualRules) {
        const rule = contextualRules[key];
        if (rule.condition(riskScore)) {
            return rule;
        }
    }
    return contextualRules.extremeRisk;
}
